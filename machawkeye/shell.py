"""Interactive hunting shell (``machawkeye shell``)."""
from __future__ import annotations

import cmd
import json
import os
import shlex

from . import db, queries, report, ui, views
from .cli import print_binary, print_diff, print_findings, print_overview, print_result
from .rules import SEVERITY_ORDER

try:
    import readline  # noqa: F401  (history + completion)
except ImportError:  # pragma: no cover
    pass

HELP = """
  overview                      summary of the scan and top targets
  findings [sev] [rule] [-v]    list findings (sev = critical|high|medium|low), e.g. `findings high XPC*`
  apple / thirdparty            findings on Apple code (ASB) / third-party code (vendor programs)
  top [n]                       riskiest binaries
  show <path|substr|id>         full dossier of a binary (entitlements, dylibs, XPC, findings...)
  use <path|substr|id>          select a binary; then `show`, `ents`, `dylibs`, `findings` work on it
  ents <pattern>                who holds an entitlement (wildcards ok: *tcc*)
  mach <pattern>                which daemon serves a mach service
  search <text>                 search binaries by path / identifier / signer
  filter <name>                 list binaries: apple, third-party, root, suid, running, helpers, daemons,
                                injectable, privileged, no-lv, entitled, writable
  q <id>                        run a saved hunting query (see `queries`)
  queries                       list saved queries
  sql <SELECT ...>              raw SQL against the scan DB
  triage <finding id> <status> [notes]   mark a finding (new|investigating|confirmed|false-positive|reported)
  paths [sev] [-v]              correlated attack paths: door -> pivots -> prize, ranked
  auto [--active] [-v]          correlate (and, with --active on a live Mac, verify) the top paths
  verify <id|path> [--probe] [--trace N] [--trigger-cmd CMD] [--probe-tmp]
                                re-check a finding live, checklist + adjusted severity
  sipgraph [root]               SIP inheritance graph (what heritable binaries spawn, recursively)
  triggers <path|id> [--auto]   how a binary gets started (launchd, parents, XPC hosts, references)
  draft <finding id> [file]     generate a bug bounty report draft for a finding
  report <md|html|sarif|json> <file>    export a report
  diff <older.db>               what is new in this scan, by bounty category
  open <db>                     switch database
  exit
"""


class Shell(cmd.Cmd):
    intro_tpl = "%s\n  db: %s   type `help` for commands, `overview` to start\n"

    def __init__(self, dbpath: str):
        super().__init__()
        self.dbpath = dbpath
        self.con = None
        self.current = None
        self._open(dbpath)
        self.intro = self.intro_tpl % (ui.banner(), dbpath)

    # ---------------------------------------------------------------- utils
    def _open(self, path):
        if not os.path.exists(path):
            print("database %s not found; run `machawkeye scan -o %s`" % (path, path))
            return
        self.con = db.connect(path)
        self.dbpath = path
        self._set_prompt()

    def _set_prompt(self):
        cur = (" " + os.path.basename(self.current["path"])) if self.current else ""
        self.prompt = ui.c("mhe", "1;94") + ui.c(cur, "1;93") + " > "

    def _need_db(self):
        if not self.con:
            print("no database open (use `open <db>`)")
            return False
        return True

    def emptyline(self):
        pass

    def default(self, line):
        if line.strip().lower().startswith("select"):
            return self.do_sql(line)
        print("unknown command: %s (type help)" % line.split()[0])

    def onecmd(self, line):
        try:
            return super().onecmd(line)
        except Exception as exc:  # keep the shell alive
            print(ui.c("error: %s" % exc, "31"))

    def do_help(self, arg):
        print(HELP)

    # ------------------------------------------------------------- commands
    def do_overview(self, arg):
        if self._need_db():
            print_overview(self.con)

    def do_findings(self, arg):
        if not self._need_db():
            return
        args = shlex.split(arg)
        verbose = "-v" in args
        args = [a for a in args if a != "-v"]
        sev, rule = None, None
        for a in args:
            if a in SEVERITY_ORDER:
                sev = SEVERITY_ORDER[: SEVERITY_ORDER.index(a) + 1]
            else:
                rule = a
        if self.current and not args:
            rows = views.findings_for(self.con, self.current["id"])
            for r in rows:
                r.setdefault("is_apple", self.current.get("is_apple"))
        else:
            rows = views.findings(self.con, severity=sev, rule=rule, limit=200)
        print_findings(rows, verbose)

    def do_apple(self, arg):
        if self._need_db():
            print_findings(views.findings(self.con, severity=SEVERITY_ORDER[:3], vendor="apple", limit=200), "-v" in arg)

    def do_thirdparty(self, arg):
        if self._need_db():
            print_findings(views.findings(self.con, severity=SEVERITY_ORDER[:3], vendor="third-party", limit=200),
                           "-v" in arg)

    def do_top(self, arg):
        if not self._need_db():
            return
        n = int(arg) if arg.strip().isdigit() else 25
        rows = views.binaries(self.con, limit=n)
        print(ui.table(["id", "risk", "level", "priv", "inject", "#", "path"],
                       [[r["id"], r["risk_score"], r["risk_level"], r["privileged"], r["injectable"],
                         r["findings_count"], r["path"]] for r in rows]))

    def do_use(self, arg):
        if not self._need_db() or not arg.strip():
            return
        b = views.binary(self.con, arg.strip())
        if not b:
            print("no match")
            return
        self.current = b
        self._set_prompt()
        print("selected %s (risk %s, %d findings)" % (b["path"], b["risk_score"], len(b["findings"])))

    def do_back(self, arg):
        self.current = None
        self._set_prompt()

    def do_show(self, arg):
        if not self._need_db():
            return
        b = views.binary(self.con, arg.strip()) if arg.strip() else self.current
        if not b:
            print("usage: show <path|substr|id> (or `use` one first)")
            return
        print_binary(b)

    def do_ents(self, arg):
        if not self._need_db():
            return
        if not arg.strip() and self.current:
            for k, v in sorted(self.current["entitlements"].items()):
                print("  %s = %s" % (k, ui.dim(json.dumps(v)[:200])))
            return
        rows = views.entitlement_holders(self.con, arg.strip() or "*")
        print(ui.table(["key", "path", "value", "inject", "risk"],
                       [[r["key"], r["path"], r["value"][:60], r["injectable"], r["risk_level"]] for r in rows]))

    def do_dylibs(self, arg):
        if not self.current:
            print("use <binary> first")
            return
        print(ui.table(["kind", "status", "hijack", "raw", "resolved", "reason"],
                       [[d["kind"], d["status"], d["hijackable"], d["raw"], d["resolved"], d["reason"]]
                        for d in self.current["dylibs"]]))

    def do_mach(self, arg):
        if self._need_db():
            rows = views.mach_service(self.con, arg.strip())
            print(ui.table(["service", "domain", "user", "program", "risk"],
                           [[r["name"], r["domain"], r["user"], r["program"], r["risk_level"]] for r in rows]))

    def do_search(self, arg):
        if self._need_db():
            rows = views.binaries(self.con, search=arg.strip(), limit=100)
            print(ui.table(["id", "risk", "priv", "inject", "identifier", "path"],
                           [[r["id"], r["risk_score"], r["privileged"], r["injectable"], r["identifier"], r["path"]]
                            for r in rows]))

    def do_filter(self, arg):
        if self._need_db():
            rows = views.binaries(self.con, flt=arg.strip(), limit=200)
            print(ui.table(["id", "risk", "priv", "inject", "path"],
                           [[r["id"], r["risk_score"], r["privileged"], r["injectable"], r["path"]] for r in rows]))

    def do_queries(self, arg):
        for q in queries.QUERIES:
            print("  %-22s %-14s %s" % (q["id"], q["category"][:14], q["title"]))

    def do_q(self, arg):
        if not self._need_db():
            return
        q = queries.by_id(arg.strip())
        if not q:
            print("unknown query id (see `queries`)")
            return
        print(ui.dim(q["description"]))
        print_result(db.query(self.con, q["sql"]))

    def do_sql(self, arg):
        if self._need_db():
            print_result(db.query(self.con, arg))

    def do_triage(self, arg):
        parts = shlex.split(arg)
        if len(parts) < 2 or not parts[0].isdigit():
            print("usage: triage <finding id> <status> [notes]")
            return
        views.set_finding_status(self.con, int(parts[0]), parts[1], " ".join(parts[2:]) or None)
        print("finding %s -> %s" % (parts[0], parts[1]))

    def do_verify(self, arg):
        from . import verify
        parts = shlex.split(arg)
        opts = {"probe": "--probe" in parts, "trace": 0, "trigger_cmd": None, "probe_tmp": "--probe-tmp" in parts}
        if "--trace" in parts:
            i = parts.index("--trace")
            opts["trace"] = int(parts[i + 1]) if i + 1 < len(parts) and parts[i + 1].isdigit() else 30
        if "--trigger-cmd" in parts:
            i = parts.index("--trigger-cmd")
            opts["trigger_cmd"] = parts[i + 1] if i + 1 < len(parts) else None
        if opts["probe_tmp"] and not opts["trace"]:
            opts["trace"] = 30
        keys = [p for p in parts if not p.startswith("--") and p != str(opts["trace"]) and p != opts["trigger_cmd"]]
        if not keys:
            print("usage: verify <finding id|path> [--probe] [--trace N] [--trigger-cmd CMD]")
            return
        targets = verify.resolve_finding(self.con, keys[0])
        if not targets:
            print("no finding matches " + keys[0])
            return
        for f in targets[:10]:
            v = verify.verify_finding(self.con, f, opts)
            verify.save(self.con, v, opts)
            verify.print_verification(v, ui)
            print()

    def do_paths(self, arg):
        """paths [min-severity] [-v]   correlated attack paths (door -> pivots -> prize)."""
        from . import correlate
        parts = shlex.split(arg)
        sev = next((p for p in parts if p in SEVERITY_ORDER), "medium")
        paths = correlate.attack_paths(self.con, min_severity=sev, limit=60)
        correlate.render_text(paths, ui, limit=60, verbose="-v" in parts or "--verbose" in parts)

    def do_auto(self, arg):
        """auto [--active]   correlate (and, with --active on a live Mac, verify) attack paths."""
        from . import auto, correlate
        parts = shlex.split(arg)
        res = auto.run(self.con, {"active": "--active" in parts, "min_severity": "medium", "limit": 60},
                       log=lambda s: print(ui.dim("[*] " + s)))
        correlate.render_text(res["paths"], ui, limit=60, verbose="-v" in parts or "--verbose" in parts)

    def do_sipgraph(self, arg):
        from . import cli
        import argparse
        cli.cmd_sipgraph(argparse.Namespace(db=self.dbpath, root=arg.strip() or None, rebuild=False, low=False,
                                            all=False, json=False))

    def do_triggers(self, arg):
        from . import cli
        import argparse
        parts = shlex.split(arg)
        keys = [p for p in parts if not p.startswith("--")]
        if not keys:
            print("usage: triggers <path|id> [--auto]")
            return
        cli.cmd_triggers(argparse.Namespace(db=self.dbpath, target=keys[0], auto="--auto" in parts, per=12,
                                            fast="--fast" in parts, json=False))

    def do_draft(self, arg):
        parts = shlex.split(arg)
        if not parts or not parts[0].isdigit():
            print("usage: draft <finding id> [file]")
            return
        text = report.bounty_draft(self.con, int(parts[0]))
        if len(parts) > 1:
            with open(parts[1], "w") as fh:
                fh.write(text)
            print("draft written to " + parts[1])
        else:
            print(text)

    def do_report(self, arg):
        parts = shlex.split(arg)
        if len(parts) != 2:
            print("usage: report <md|html|sarif|json> <file>")
            return
        with open(parts[1], "w") as fh:
            fh.write(report.render(self.con, parts[0]))
        print("written " + parts[1])

    def do_diff(self, arg):
        from .diff import diff
        print_diff(diff(arg.strip(), self.dbpath))

    def do_open(self, arg):
        self.current = None
        self._open(arg.strip())

    def do_exit(self, arg):
        return True

    do_quit = do_exit
    do_EOF = do_exit

    def complete_q(self, text, *a):
        return [q["id"] for q in queries.QUERIES if q["id"].startswith(text)]

    def complete_filter(self, text, *a):
        opts = ["apple", "third-party", "root", "suid", "running", "helpers", "daemons", "injectable",
                "privileged", "no-lv", "entitled", "writable"]
        return [o for o in opts if o.startswith(text)]
