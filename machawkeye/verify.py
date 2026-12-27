"""Automated verification of findings.

``machawkeye verify <finding id | path>`` re-checks a finding against the live
system and turns the static lead into a checklist an analyst (and a bounty
report) can rely on:

* common checks for every finding: the binary is still there and unchanged
  (cdhash), our parser agrees with ``codesign``, the rule still fires on the
  live file, what the attacker actually gains (entitlements, TCC, root,
  sandbox), and whether the macOS build differs from the scan;
* rule specific checks, e.g. ``INJ-TASK-PORT`` (Developer Tools access,
  platform binary task-port restriction, an optional ``task_for_pid`` probe as
  the attacker user) and ``SIP-HERITABLE-SPAWN`` (spawn APIs, interpreters and
  attacker-controlled paths in the binary, who can reach it, optional
  ``eslogger exec`` trace while a trigger command runs).

Everything is read-only by default. Active tests only run when asked:
``--probe`` spawns the target *suspended* (it never executes a single
instruction), takes its task port as the attacker uid and kills it;
``--trace`` runs ``eslogger`` (root + Full Disk Access) for N seconds.

Each check is ``confirmed`` (supports exploitability), ``refuted`` (breaks a
precondition), ``manual`` (needs a human), ``warn`` or ``info``. The verdict
and an adjusted severity are stored in the ``verifications`` table, the
finding's severity is updated, and the bounty draft includes the checklist.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import bounty, flags, fstrace, rules, system, views
from .analyzer import analyze_file
from .bundles import bundle_info
from .knowledge import entitlement_truthy
from .rules import SEVERITY_ORDER, SEVERITY_SCORE

CONFIRMED, REFUTED, MANUAL, WARN, INFO = "confirmed", "refuted", "manual", "warn", "info"
ICONS = {CONFIRMED: "[+]", REFUTED: "[x]", MANUAL: "[?]", WARN: "[!]", INFO: "[i]"}

APPLE_SECURITY_NOTES = "https://support.apple.com/en-us/100100"
CONTEXT_KEYS = ("launchd_jobs", "is_daemon", "running", "is_helper_tool", "run_as_root", "root_reason",
                "mach_services", "is_bundle_main", "tcc_grants", "in_trust_cache", "trust_cache_category",
                "auth_rules")
# rules whose precondition *is* a live permission state: reproducing it live confirms it
CONFIRM_ON_REPRO = {"INJ-DYLIB-HIJACK", "FS-LAUNCHD-WRITABLE", "FS-WRITABLE-PRIV-BINARY"}
INTERPRETERS = {
    "zsh": "zsh always reads $ZDOTDIR/.zshenv (and ~/.zshenv): the Shrootless pattern (CVE-2021-30892)",
    "bash": "bash reads $BASH_ENV in non-interactive mode; functions can be exported through the environment",
    "sh": "/bin/sh is bash/zsh/dash: check which one and whether ENV/BASH_ENV is honoured",
    "perl": "PERL5OPT / PERL5LIB load attacker modules",
    "python": "PYTHONPATH / PYTHONSTARTUP / site-packages in a writable location",
    "python3": "PYTHONPATH / PYTHONSTARTUP / site-packages in a writable location",
    "ruby": "RUBYOPT / RUBYLIB load attacker code",
    "osascript": "AppleScript / JXA run with the parent's rights; look for scripts you can write",
    "node": "NODE_OPTIONS=--require loads attacker JS",
}
SPAWN_SUSPENDED = 0x0080  # POSIX_SPAWN_START_SUSPENDED


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    blocking: bool = False      # a refuted blocking check kills the finding
    commands: List[str] = field(default_factory=list)


@dataclass
class Verification:
    finding_id: int
    rule: str
    path: str
    severity_before: str
    severity_after: str = ""
    verdict: str = MANUAL
    summary: str = ""
    checks: List[Check] = field(default_factory=list)
    os_build: str = ""
    ts: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------
DDL = """CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY, finding_id INTEGER, ts TEXT, verdict TEXT, severity_before TEXT,
    severity_after TEXT, os_build TEXT, summary TEXT, checks TEXT, options TEXT)"""


def ensure_table(con) -> None:
    con.execute(DDL)


def latest(con, finding_id: int) -> Optional[Dict[str, Any]]:
    try:
        r = con.execute("SELECT * FROM verifications WHERE finding_id=? ORDER BY id DESC LIMIT 1",
                        (finding_id,)).fetchone()
    except Exception:  # table missing on a read-only / old database
        return None
    if not r:
        return None
    d = dict(r)
    d["checks"] = json.loads(d["checks"] or "[]")
    return d


# What a live trace showed, short enough for one line of a list. A trace that never saw the target proves
# nothing, so "no data" must not read like "ruled out".
OUTCOMES = {"confirmed": "confirmed", "refuted": "ruled out", "lead": "operations to review",
            "safe": "handled planted paths safely", "not-reached": "ran, temp path not reached",
            "nothing": "ran, nothing attacker-writable", "no-data": "no usable trace"}


def outcome(verdict: str, checks: List[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    """How the live trace stored in ``checks`` ended (code + one-line text); None if nothing was traced."""
    by = {c.get("id"): c for c in checks}
    fs, probe = by.get("fs") or {}, by.get("probe_tmp") or {}
    flagged = (fs.get("evidence") or {}).get("flagged") or []
    review = [x for x in flagged if x.get("severity") in ("critical", "high", "medium")]
    if verdict in (CONFIRMED, REFUTED):
        code, text = verdict, ""
    elif not fs or "not traced" in (fs.get("detail") or ""):
        return None
    elif fs.get("status") == MANUAL:
        code, text = "no-data", fs.get("detail") or "no file activity was recorded"
    elif review:
        code, text = "lead", "%d operation(s) to review, first: %s %s (%s)" % (
            len(review), review[0].get("op"), review[0].get("path"), review[0].get("issue"))
    elif any(r.get("read_only") for r in (probe.get("evidence") or {}).get("results") or []):
        code, text = "lead", probe.get("detail") or ""
    elif probe.get("status") == REFUTED:
        code, text = "safe", probe.get("detail") or ""
    elif probe.get("status") == MANUAL:
        code, text = "not-reached", "it ran but never touched the temp path, so that code was not exercised"
    else:
        code, text = "nothing", fs.get("detail") or ""
    return {"code": code, "text": text or OUTCOMES[code]}


def outcomes(con) -> Dict[int, Dict[str, str]]:
    """finding id -> outcome of its latest live trace."""
    out: Dict[int, Dict[str, str]] = {}
    try:
        rows = con.execute("SELECT finding_id, verdict, checks FROM verifications ORDER BY id").fetchall()
    except Exception:  # table missing on a read-only / old database
        return out
    for r in rows:
        o = outcome(r["verdict"], json.loads(r["checks"] or "[]"))
        if o:
            out[r["finding_id"]] = o
    return out


def original_severity(con, finding: Dict[str, Any]) -> str:
    """Severity the scanner assigned, before any verification adjusted it."""
    try:
        r = con.execute("SELECT severity_before FROM verifications WHERE finding_id=? ORDER BY id LIMIT 1",
                        (finding["id"],)).fetchone()
    except Exception:
        r = None
    return r[0] if r and r[0] else finding["severity"]


def save(con, v: Verification, options: Dict[str, Any]) -> None:
    ensure_table(con)
    con.execute("INSERT INTO verifications(finding_id, ts, verdict, severity_before, severity_after, os_build, "
                "summary, checks, options) VALUES (?,?,?,?,?,?,?,?,?)",
                (v.finding_id, v.ts, v.verdict, v.severity_before, v.severity_after, v.os_build, v.summary,
                 json.dumps([asdict(c) for c in v.checks], default=str), json.dumps(options)))
    con.execute("UPDATE findings SET severity=?, score=? WHERE id=?",
                (v.severity_after, SEVERITY_SCORE.get(v.severity_after, 0), v.finding_id))
    status = {CONFIRMED: "confirmed", REFUTED: "false-positive"}.get(v.verdict)
    if status:
        con.execute("UPDATE findings SET status=? WHERE id=? AND status IN ('new', 'investigating')",
                    (status, v.finding_id))
    con.commit()


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _meta_principal(meta: Dict[str, Any]) -> system.Principal:
    uid = meta.get("principal_uid")
    who = system.Principal.for_uid(uid) if isinstance(uid, int) else system.Principal.current()
    who.base = meta.get("sysroot") or "/"
    return who


def _offline(meta: Dict[str, Any]) -> bool:
    return (meta.get("sysroot") or "/") not in ("", "/")


def _which(name: str) -> Optional[str]:
    return shutil.which(name) or next((p for p in ("/usr/bin/" + name, "/usr/sbin/" + name) if os.path.exists(p)),
                                      None)


def _lower(sev: str, steps: int = 1) -> str:
    i = min(len(SEVERITY_ORDER) - 1, SEVERITY_ORDER.index(sev) + steps) if sev in SEVERITY_ORDER else 0
    return SEVERITY_ORDER[i]


def codesign_entitlements(path: str) -> Optional[Dict[str, Any]]:
    """Entitlements according to Apple's codesign, or None if unavailable."""
    cs = _which("codesign") if system.IS_MACOS else None
    if not cs:
        return None
    try:
        p = subprocess.run([cs, "-d", "--entitlements", "-", "--xml", path], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    out = p.stdout
    start = out.find(b"<?xml")
    if start < 0:
        return {} if p.returncode == 0 else None
    import plistlib
    try:
        return plistlib.loads(out[start:])
    except Exception:
        return None


def _run_as(uid: int, gid: int, gids: List[int]) -> Dict[str, Any]:
    """subprocess kwargs to drop to the attacker uid when running as root."""
    if os.getuid() != 0 or uid == 0:
        return {}
    if sys.version_info >= (3, 9):
        return {"user": uid, "group": gid, "extra_groups": gids[:16]}

    def demote():  # pragma: no cover - python 3.8
        os.setgroups(gids[:16])
        os.setgid(gid)
        os.setuid(uid)
    return {"preexec_fn": demote}


def _principal_ids(who: system.Principal) -> Tuple[int, List[int]]:
    import pwd
    try:
        gid = pwd.getpwuid(who.uid).pw_gid
    except KeyError:
        gid = next(iter(who.gids), 20)
    return gid, sorted(who.gids)


# --------------------------------------------------------------------------
# task_for_pid probe (runs in a child process as the attacker uid)
# --------------------------------------------------------------------------
def _probe_main(argv: List[str]) -> int:
    """python -m machawkeye.verify --probe-task (--pid N | --spawn PATH)  -> JSON on stdout."""
    import ctypes
    import signal
    res: Dict[str, Any] = {"uid": os.getuid()}
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    self_task = ctypes.c_uint.in_dll(libc, "mach_task_self_").value
    spawned = None
    try:
        if argv[0] == "--spawn":
            attr = ctypes.c_void_p()
            libc.posix_spawnattr_init(ctypes.byref(attr))
            libc.posix_spawnattr_setflags(ctypes.byref(attr), ctypes.c_short(SPAWN_SUSPENDED))
            pid = ctypes.c_int()
            path = argv[1].encode()
            args = (ctypes.c_char_p * 2)(path, None)
            envp = (ctypes.c_char_p * 1)(None)
            rc = libc.posix_spawn(ctypes.byref(pid), path, None, ctypes.byref(attr), args, envp)
            libc.posix_spawnattr_destroy(ctypes.byref(attr))
            if rc != 0:
                res["error"] = "posix_spawn failed: %s" % os.strerror(rc)
                print(json.dumps(res))
                return 0
            spawned = pid.value
            target = spawned
            res["spawned_suspended_pid"] = spawned
        else:
            target = int(argv[1])
        port = ctypes.c_uint()
        kr = libc.task_for_pid(self_task, target, ctypes.byref(port))
        res["task_for_pid_kr"] = kr
        if kr == 0:
            if spawned:
                # only on the suspended copy we own: prove the port is a usable *control* port
                th = ctypes.c_uint()
                kr2 = libc.thread_create(port.value, ctypes.byref(th))
                res["thread_create_kr"] = kr2
                if kr2 == 0:
                    libc.thread_terminate(th.value)
            libc.mach_port_deallocate(self_task, port.value)
    finally:
        if spawned:
            try:
                os.kill(spawned, signal.SIGKILL)
                os.waitpid(spawned, 0)
            except OSError:
                pass
    print(json.dumps(res))
    return 0


def task_port_probe(path: str, who: system.Principal, pid: Optional[int] = None,
                    timeout: int = 20) -> Dict[str, Any]:
    if not system.IS_MACOS:
        return {"error": "not macOS"}
    if os.getuid() not in (0, who.uid):
        return {"error": "run as the attacker user or with sudo to probe as uid %d" % who.uid}
    gid, gids = _principal_ids(who)
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": pkg_parent}
    args = [sys.executable, "-m", "machawkeye.verify", "--probe-task"]
    args += ["--pid", str(pid)] if pid else ["--spawn", path]
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env, cwd="/",
                           **_run_as(who.uid, gid, gids))
        return json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {"error": p.stderr[-400:]}
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return {"error": str(exc)}


# --------------------------------------------------------------------------
# eslogger trace (see fstrace.py)
# --------------------------------------------------------------------------
def parse_eslogger(lines: List[str], target: str) -> Dict[str, Any]:
    """Children of ``target`` from eslogger JSON lines (kept for API compatibility)."""
    return fstrace.parse(lines, target)


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------
class Ctx:
    def __init__(self, con, finding: Dict[str, Any], binary: Dict[str, Any], meta: Dict[str, Any], opts: Dict[str, Any]):
        self.con, self.finding, self.binary, self.meta, self.opts = con, finding, binary, meta, opts
        self.who = _meta_principal(meta)
        self.offline = _offline(meta)
        self.path = finding["path"]
        self.live: Dict[str, Any] = {}
        self.checks: List[Check] = []
        self.no_impact = False
        self.platform_block = False
        self._trace: Optional[Dict[str, Any]] = None
        self.used_trigger: Optional[str] = None

    def trace(self) -> Optional[Dict[str, Any]]:
        """eslogger trace of the target, run at most once per verification (None if not requested)."""
        secs = int(self.opts.get("trace") or 0)
        if not secs or self.offline or not self.finding.get("binary_id"):
            return None
        if self._trace is None:
            gid, gids = _principal_ids(self.who)
            run_as = _run_as(self.who.uid, gid, gids)
            probe = None
            if self.opts.get("probe_tmp"):
                live = self.live or {}
                probe = list(live.get("interesting_strings") or []) + list(live.get("path_strings") or [])
            trig = self.opts.get("trigger_cmd")
            if not trig:  # reuse a verified trigger of the target or of the SIP root that spawns it
                from . import triggers
                trig = triggers.best(self.con, self.path)
                inh = self.inheritance()
                if not trig and inh:
                    trig = triggers.best(self.con, inh["root_path"])
                self.used_trigger = trig
            job = None
            if not trig and self.opts.get("start_job"):
                from . import triggers
                job = triggers.idle_job(self.con, self.path, self.who.uid)
            res = fstrace.run_trace(self.path, secs, trig, self.who, run_as, probe, start_job=job)
            # second pass: if the target ran and touched attacker-replaceable paths we didn't plant
            # on, re-trace with canaries on the paths it actually used (this is what catches mds).
            if probe is not None and fstrace.ran(res) and not res.get("error"):
                observed = fstrace.observed_decoy_candidates(res, self.who)
                planted = {p.get("path") for p in (res.get("probe_tmp") or [])}
                observed = [p for p in observed if p not in planted]
                if observed:
                    res2 = fstrace.run_trace(self.path, secs, trig, self.who, run_as, probe, observed_paths=observed,
                                             start_job=job)
                    if fstrace.ran(res2) and not res2.get("error"):
                        res = res2
            self._trace = res
        return self._trace

    def inheritance(self) -> Optional[Dict[str, Any]]:
        try:
            r = self.con.execute("SELECT * FROM sip_inheritors WHERE path=? ORDER BY "
                             "CASE confidence WHEN 'confirmed' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                             "ELSE 3 END, depth LIMIT 1",
                                 (self.path,)).fetchone()
        except Exception:
            return None
        if not r:
            return None
        d = dict(r)
        d["via"] = json.loads(d["via"] or "[]")
        return d

    def add(self, *a, **kw) -> Check:
        c = Check(*a, **kw)
        self.checks.append(c)
        return c


def _live_facts(ctx: Ctx) -> Dict[str, Any]:
    stored = ctx.binary.get("facts") or {}
    f = analyze_file(ctx.path, ctx.who, ctx.meta.get("sysroot") or "/")
    if "filetype" not in f:
        return f
    for k in CONTEXT_KEYS:
        if k in stored:
            f[k] = stored[k]
    if not ctx.offline and system.IS_MACOS:
        procs = system.running_processes()
        f["running"] = procs.get(os.path.realpath(ctx.path), [])
    b = f.get("bundle") or ""
    f["bundle_info"] = bundle_info(b) if b else {}
    inh = ctx.inheritance()
    if inh:
        f["sip_inherited_from"] = {"root": inh["root_path"], "depth": inh["depth"], "via": inh["via"],
                                   "confidence": inh["confidence"]}
    rules.derive(f)
    return f


def check_common(ctx: Ctx) -> None:
    path = ctx.path
    if not os.path.lexists(path):
        ctx.add("present", "Target still exists", REFUTED, "%s is gone (updated or removed by macOS)" % path,
                blocking=True)
        return
    if not ctx.finding.get("binary_id"):
        return  # job-level finding (plist path), handled by the rule check
    f = ctx.live = _live_facts(ctx)
    if "filetype" not in f:
        ctx.add("present", "Target parses as Mach-O", REFUTED, "; ".join(f.get("errors", [])), blocking=True)
        return
    old = ctx.binary.get("cdhash") or ""
    if old and f.get("cdhash") and old != f["cdhash"]:
        ctx.add("unchanged", "Binary unchanged since the scan", WARN,
                "cdhash changed %s -> %s: the binary was updated, results below use the live file" % (old, f["cdhash"]))
    else:
        ctx.add("unchanged", "Binary unchanged since the scan", INFO, "cdhash %s" % (f.get("cdhash") or "-"))

    ents = f.get("entitlements") or {}
    cs = None if ctx.offline else codesign_entitlements(path)
    if cs is None:
        ctx.add("codesign", "Entitlements cross-checked with codesign", MANUAL,
                "codesign not available here (offline / not macOS)",
                commands=["codesign -d --entitlements - --xml '%s' | plutil -p -" % path])
    else:
        missing, extra = sorted(set(ents) - set(cs)), sorted(set(cs) - set(ents))
        if missing or extra:
            ctx.add("codesign", "Entitlements cross-checked with codesign", WARN,
                    "parser and codesign disagree", {"only_parser": missing, "only_codesign": extra})
        else:
            ctx.add("codesign", "Entitlements cross-checked with codesign", CONFIRMED,
                    "%d entitlements, identical to codesign" % len(ents))

    rule_id = ctx.finding["rule"]
    live = {x.rule: x for x in rules.evaluate(f)}
    if rule_id.startswith("SIP-INHERITOR-") and ctx.inheritance():
        live[rule_id] = None  # derived from the SIP graph, not from the binary alone
    if rule_id in live:
        # a confirm-on-repro door only counts as confirmed if the live rule still rates it a real
        # escalation. If the rule now judges it a dead end (e.g. a writable binary whose TCC grant
        # is reset by the swap -> downgraded to low), the precondition holds but the door does not
        # open, so record it as a precondition rather than a confirmation.
        lf = live[rule_id]
        confirmed_repro = rule_id in CONFIRM_ON_REPRO and not (lf is not None and lf.severity in ("low", "info"))
        ctx.add("repro", "Rule still fires on the live binary", CONFIRMED if confirmed_repro else INFO,
                "%s reproduces with the current file and permissions%s" % (
                    rule_id, "" if confirmed_repro else "; precondition only, not a demonstrated escalation"))
    else:
        ctx.add("repro", "Rule still fires on the live binary", REFUTED,
                "%s no longer fires (binary, permissions or context changed); re-scan to confirm" % rule_id,
                blocking=True)

    # what does the attacker gain beyond what the user already has?
    prizes = f.get("prizes") or []
    caps = []
    for p in prizes:
        if p["cap"] not in caps:
            caps.append(p["cap"])
    sandboxed = entitlement_truthy(ents, "com.apple.security.app-sandbox")
    ev = {"capabilities": caps[:15], "prize_score": f.get("prize_score", 0), "sandboxed": sandboxed,
          "tcc_grants": [g.get("service") for g in f.get("tcc_grants") or []],
          "runs_as_root": bool(f.get("run_as_root")), "root_reason": f.get("root_reason", "")}
    if f.get("prize_score", 0) < 30 and not f.get("run_as_root") and not (f.get("suid") and f.get("uid") == 0):
        ctx.no_impact = True
        ctx.add("impact", "Attacker gains something beyond the user", REFUTED,
                "no privileged entitlements, TCC grants or root: likely no impact", ev)
    else:
        ctx.add("impact", "Attacker gains something beyond the user", CONFIRMED,
                "gains: %s%s" % (", ".join(caps[:6]) or "root", " (inside the App Sandbox)" if sandboxed else ""), ev)


def check_environment(ctx: Ctx) -> None:
    scan_os = ctx.meta.get("os") or {}
    if ctx.offline:
        ctx.add("os", "Same macOS build as the scan", INFO, "offline scan of %s" % ctx.meta.get("sysroot"))
    else:
        now = system.os_info()
        if scan_os.get("build") and now.get("build") and scan_os.get("build") != now.get("build"):
            ctx.add("os", "Same macOS build as the scan", WARN,
                    "scan on %s, now %s: re-scan before trusting results" % (scan_os.get("build"), now.get("build")))
        else:
            ctx.add("os", "Same macOS build as the scan", INFO,
                    "%s %s (%s)" % (now.get("product", ""), now.get("version", ""), now.get("build", "")))
        sip = now.get("sip", "")
        if sip and "enabled" not in sip.lower():
            ctx.add("sip", "SIP enabled on the test machine", WARN,
                    "%s: results may not match a default install; confirm on a machine with SIP on" % sip.strip())
    ctx.add("novelty", "Not already fixed / known", MANUAL,
            "Search Apple's security release notes and public research for this component before reporting",
            commands=["open %s" % APPLE_SECURITY_NOTES])
    ctx.add("vm", "Reproduced on a clean, up-to-date VM with SIP on", MANUAL,
            "Use a macOS VM (UTM / Virtualization.framework) on the latest release or beta, snapshot it, "
            "and write the PoC there")


def check_task_port(ctx: Ctx) -> None:
    f = ctx.live
    if not f:
        return
    ok = bool(f.get("get_task_allow"))
    ctx.add("gta", "get-task-allow present on the installed binary", CONFIRMED if ok else REFUTED,
            "" if ok else "the live signature no longer carries get-task-allow", blocking=not ok)
    if not ok:
        return
    # who can call task_for_pid on it
    dev = ""
    if system.IS_MACOS and not ctx.offline:
        dev = system.run(["/usr/sbin/DevToolsSecurity", "-status"]).strip()
    in_dev_group = 204 in ctx.who.gids  # _developer
    detail = ("As root the task port is obtainable. As the unprivileged user the caller also needs Developer "
              "Tools access (DevToolsSecurity / _developer group) or a debugger entitlement.")
    ev = {"DevToolsSecurity": dev or "unknown", "attacker_in__developer": in_dev_group}
    if "enabled" in dev.lower() or in_dev_group:
        st = CONFIRMED
    elif "disabled" in dev.lower():
        st = WARN
        detail += " Developer Tools access is disabled here: as the plain user this needs root or user approval."
    else:
        st = INFO
    ctx.add("devtools", "Unprivileged task_for_pid possible", st, detail, ev)
    if f.get("platform_binary"):
        ctx.platform_block = True
        ctx.add("platform", "Task control port usable from a non-platform caller", WARN,
                "Platform binary: XNU refuses a platform task's control port to non-platform callers "
                "(task_conversion_eval) on current macOS. Prove that thread_create works, not just task_for_pid.",
                commands=["sudo machawkeye verify %d --probe" % ctx.finding["id"]])
    if ctx.offline or not system.IS_MACOS:
        ctx.add("probe", "task_for_pid as the attacker", MANUAL, "needs the live Mac",
                commands=["sudo machawkeye verify %d --probe" % ctx.finding["id"]])
        return
    if not ctx.opts.get("probe"):
        ctx.add("probe", "task_for_pid as the attacker", MANUAL,
                "not run (add --probe: spawns the binary suspended, takes the task port as uid %d, kills it)"
                % ctx.who.uid, commands=["sudo machawkeye verify %d --probe" % ctx.finding["id"]])
        return
    res = task_port_probe(ctx.path, ctx.who)
    if res.get("error"):
        ctx.add("probe", "task_for_pid as the attacker", MANUAL, res["error"], res)
    elif res.get("task_for_pid_kr") == 0 and res.get("thread_create_kr", 0) == 0:
        ctx.platform_block = False
        ctx.add("probe", "task_for_pid as the attacker", CONFIRMED,
                "uid %s obtained a usable control port (thread_create succeeded)" % res.get("uid"), res)
    elif res.get("task_for_pid_kr") == 0:
        ctx.add("probe", "task_for_pid as the attacker", REFUTED,
                "task port returned but thread_create failed (kr %s): restricted port" % res.get("thread_create_kr"),
                res, blocking=True)
    else:
        ctx.add("probe", "task_for_pid as the attacker", REFUTED,
                "task_for_pid denied for uid %s (kr %s)" % (res.get("uid"), res.get("task_for_pid_kr")), res,
                blocking=True)


WORLD_WRITABLE = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/")


def _controllable(path: str, who: system.Principal, sysroot: str) -> str:
    offline = sysroot not in ("", "/")
    p = system.rooted(sysroot, path) if offline else path
    if offline and path.startswith(WORLD_WRITABLE) and not os.path.lexists(p):
        return "world-writable location on macOS (create / squat it first)"
    if os.path.lexists(p):
        ok, why = system.can_write_file(p, who)
    else:
        ok, why = system.can_create(p, who)
    return why if ok else ""


def _reachability(ctx: Ctx) -> None:
    f = ctx.live
    ev: Dict[str, Any] = {}
    notes = []
    if "/XPCServices/" in ctx.path:
        host = ctx.path.split("/XPCServices/")[0]
        parts = host.split("/")
        container = next((p for p in reversed(parts) if p.endswith((".framework", ".app", ".bundle"))),
                         os.path.basename(host))
        host = "/".join(parts[:parts.index(container) + 1]) if container in parts else host
        ev["xpc_service_of"] = host
        name = container.rsplit(".", 1)[0]
        try:
            rows = ctx.con.execute("SELECT DISTINCT b.path FROM dylibs d JOIN binaries b ON b.id=d.binary_id "
                                   "WHERE d.raw LIKE ? LIMIT 15", ("%/" + name + ".framework/%",)).fetchall()
            ev["host_framework_clients"] = [r[0] for r in rows]
        except Exception:
            pass
        notes.append("app-scoped XPC service: only processes that load %s can connect" % os.path.basename(host))
    jobs = f.get("launchd_jobs") or []
    if jobs:
        ev["launchd_jobs"] = [{"label": j.get("label"), "user": j.get("user"), "domain": j.get("domain")} for j in jobs]
    if f.get("mach_services"):
        ev["mach_services"] = f["mach_services"]
        notes.append("reachable through %d mach service(s)" % len(f["mach_services"]))
    markers = set(f.get("objc_markers") or [])
    if markers:
        ev["client_checks_seen"] = sorted(markers)
    if f.get("bundle_info", {}).get("url_schemes"):
        ev["url_schemes"] = f["bundle_info"]["url_schemes"]
    if not (jobs or f.get("mach_services") or "/XPCServices/" in ctx.path):
        notes.append("no launchd job or mach service: find who executes it (eslogger exec, strings in other binaries)")
    ctx.add("reach", "Who can trigger it", MANUAL if not f.get("mach_services") else INFO, "; ".join(notes), ev,
            commands=["sudo eslogger exec | grep -F '%s'" % os.path.basename(ctx.path)])


def check_sip_heritable(ctx: Ctx) -> None:
    f = ctx.live
    if not f:
        return
    ents = f.get("entitlements") or {}
    ok = entitlement_truthy(ents, "com.apple.rootless.install.heritable")
    ctx.add("heritable", "rootless.install.heritable on the installed binary", CONFIRMED if ok else REFUTED,
            blocking=not ok)
    if not ok:
        return
    spawn = (f.get("imports") or {}).get("process_spawn") or []
    ctx.add("spawn", "Spawns child processes", CONFIRMED if spawn else REFUTED, ", ".join(spawn),
            blocking=not spawn)
    strings = f.get("interesting_strings") or []
    interp = []
    for s in strings:
        base = os.path.basename(s.split()[0]) if s.startswith("/") else ""
        if base in INTERPRETERS:
            interp.append({"binary": s, "vector": INTERPRETERS[base]})
    sysroot = ctx.meta.get("sysroot") or "/"
    ctrl = []
    for s in strings:
        if s.startswith("/") and not s.startswith(("/bin/", "/usr/bin/")):
            why = _controllable(s.rstrip("/").split()[0], ctx.who, sysroot)
            if why:
                ctrl.append({"path": s, "why": why})
    if interp:
        ctx.add("interpreters", "Runs interpreters whose environment can carry code", CONFIRMED,
                "; ".join("%s: %s" % (i["binary"], i["vector"]) for i in interp), {"interpreters": interp})
    if ctrl:
        ctx.add("paths", "References paths the attacker controls", CONFIRMED,
                ", ".join(c["path"] for c in ctrl[:8]), {"paths": ctrl})
    elif strings:
        ctx.add("paths", "References paths the attacker controls", INFO,
                "none of the %d interesting strings is attacker-writable" % len(strings))
    _reachability(ctx)
    res = ctx.trace()
    if res is None:
        ctx.add("trace", "Children observed with eslogger", MANUAL,
                "not run (add --trace SECONDS [--trigger-cmd '...'] with sudo)",
                commands=["sudo machawkeye verify %d --trace 30 --trigger-cmd '<how to make it run>'"
                          % ctx.finding["id"]])
        return
    if res.get("error"):
        ctx.add("trace", "Children observed with eslogger", MANUAL, res["error"])
        return
    hits = []
    for ch in res["children"]:
        base = os.path.basename(ch["path"])
        why = []
        if base in INTERPRETERS:
            why.append(INTERPRETERS[base])
        for a in ch["args"][1:]:
            if isinstance(a, str) and a.startswith("/"):
                w = _controllable(a, ctx.who, "/")
                if w:
                    why.append("arg %s: %s" % (a, w))
        if why:
            hits.append({"child": ch["path"], "args": ch["args"][:12], "why": why})
    kids = [{"path": c["path"], "args": c["args"][:12], "euid": c.get("euid")} for c in res["children"][:40]]
    if hits:
        ctx.add("trace", "Children observed with eslogger", CONFIRMED,
                "%d child process(es) the attacker can influence" % len(hits), {"hits": hits, "children": kids})
    elif res["children"]:
        ctx.add("trace", "Children observed with eslogger", INFO,
                "%d children, none obviously attacker-controlled" % len(res["children"]), {"children": kids})
    elif fstrace.ran(res):
        ctx.add("trace", "Children observed with eslogger", INFO, "target ran but spawned nothing")
    else:
        ctx.add("trace", "Children observed with eslogger", MANUAL, fstrace.empty_reason(res),
                {"trigger": res.get("trigger")})


def _privileged_process(f: Dict[str, Any], inherited: bool = False) -> bool:
    ents = f.get("entitlements") or {}
    return bool(inherited or entitlement_truthy(ents, "com.apple.rootless.install.heritable")
                or entitlement_truthy(ents, "com.apple.rootless.install")
                or f.get("run_as_root") or f.get("prize_score", 0) >= 60)


def check_fs_activity(ctx: Ctx) -> None:
    """Filesystem activity of the target (eslogger) + optional canary symlink probe."""
    f = ctx.live
    if not f or not ctx.finding.get("binary_id"):
        return
    res = ctx.trace()
    if res is None:
        if ctx.finding["rule"] in ("FS-TMP-RACE", "SIP-HERITABLE-SPAWN", "SIP-FLAG-OPS",
                                   "SIP-INHERITOR-INTERPRETER") or f.get("run_as_root") or ctx.inheritance():
            ctx.add("fs", "Filesystem activity in attacker-writable locations", MANUAL,
                    "not traced (add --trace SECONDS --trigger-cmd '...'; --probe-tmp plants canary symlinks)",
                    commands=["sudo machawkeye verify %d --trace 30 --trigger-cmd '<trigger>' --probe-tmp"
                              % ctx.finding["id"]])
        return
    if res.get("error"):
        ctx.add("fs", "Filesystem activity in attacker-writable locations", MANUAL, res["error"])
        return
    flagged = fstrace.assess(res, ctx.who, _privileged_process(f, bool(ctx.inheritance())))
    ev = {"flagged": flagged[:40], "activity": fstrace.summarize_paths(res), "events": res.get("events"),
          "target_pids": res.get("target_pids"), "trigger": res.get("trigger"), "parents": res.get("parents"),
          "log_paths": res.get("log_paths", [])[:40], "log_messages": res.get("log_messages", [])[:30]}
    worst = flagged[0]["severity"] if flagged else ""
    if flagged and worst in ("critical", "high"):
        ctx.add("fs", "Filesystem activity in attacker-writable locations", CONFIRMED,
                "%d risky operation(s), e.g. %s %s: %s" % (len(flagged), flagged[0]["op"], flagged[0]["path"],
                                                           flagged[0]["issue"]), ev)
    elif flagged:
        ctx.add("fs", "Filesystem activity in attacker-writable locations", INFO,
                "%d low/medium operation(s) in attacker-writable locations" % len(flagged), ev)
    elif res.get("fs"):
        ctx.add("fs", "Filesystem activity in attacker-writable locations", INFO,
                "%d file operations, none in attacker-writable locations" % len(res["fs"]), ev)
    else:
        ctx.add("fs", "Filesystem activity in attacker-writable locations", MANUAL,
                fstrace.empty_reason(res), ev,
                commands=["sudo machawkeye triggers %s --auto" % ctx.path,
                          "sudo machawkeye watch -t 600   # then use the Mac normally"])
    probe = res.get("probe_tmp")
    if probe is not None:
        followed = [p for p in probe if p.get("followed_symlink")]
        decoy = [p for p in probe if p.get("wrote_into_decoy_dir")]
        touched = [p for p in probe if p.get("process_touched_path")]
        # a write / metadata change through the link is a real redirect primitive; a read through it
        # proves it follows symlinks but is not, by itself, a way to write where the attacker can't.
        wrote = [p for p in probe if p.get("wrote_through_link") or p.get("metadata_changed_through_link")]
        read_only = [p for p in followed if p.get("read_only")]
        pev = {"results": probe}
        if wrote or decoy:
            how = []
            if any(p.get("wrote_through_link") for p in wrote):
                how.append("wrote file contents")
            if any(p.get("metadata_changed_through_link") for p in wrote):
                how.append("changed metadata (mode/owner/flags)")
            ctx.add("probe_tmp", "Follows planted symlinks / trusts attacker-owned dirs", CONFIRMED,
                    "followed the link and %s: %s; wrote into decoy dirs: %s" % (
                        " + ".join(how) or "touched it",
                        ", ".join(p["path"] for p in wrote) or "-",
                        ", ".join(x for p in decoy for x in p["wrote_into_decoy_dir"]) or "-"), pev)
        elif read_only:
            ctx.add("probe_tmp", "Follows planted symlinks / trusts attacker-owned dirs", MANUAL,
                    "followed the link but only READ through it (%s): no write/metadata primitive yet; "
                    "check whether a writable path reaches the same code" %
                    ", ".join(p["path"] for p in read_only), pev)
        elif touched:
            ctx.add("probe_tmp", "Follows planted symlinks / trusts attacker-owned dirs", REFUTED,
                    "touched the planted paths but did not follow them (safe handling)", pev)
        elif probe:
            extra = ""
            if fstrace.ran(res):
                # it ran but never touched our planted paths: the code that uses them was simply not
                # exercised by this trigger -- inconclusive, not proof the path is unreachable.
                extra = (" The target ran but never touched the planted path(s), so the code that uses "
                         "them was not exercised by this trigger (try one that reaches it).")
                if not fstrace.observed_decoy_candidates(res, ctx.who):
                    extra += (" Its other attacker-writable operations this run were all on existing "
                              "paths or opened refusing symlinks (nothing redirectable here).")
            ctx.add("probe_tmp", "Follows planted symlinks / trusts attacker-owned dirs", MANUAL,
                    "planted %d path(s) but the target never touched them%s" % (len(probe), extra), pev)
        else:
            ctx.add("probe_tmp", "Follows planted symlinks / trusts attacker-owned dirs", INFO,
                    "no predictable, non-existing temp path to plant")


def check_tcc_flag(ctx: Ctx) -> None:
    """TCC findings: run the user's proof of concept between two checks of Apple's TCC Target Flag."""
    poc = ctx.opts.get("poc")
    if bounty.bucket(ctx.finding) != "tcc" and not poc:
        return
    title = "Proof of concept changes the TCC Target Flag"
    if not poc or ctx.offline:
        ctx.add("tcc_flag", title, MANUAL, "write a proof of concept that sets integrity_flag, then let verify run it",
                commands=["machawkeye verify %d --poc '<command>'" % ctx.finding["id"]])
        return
    gid, gids = _principal_ids(ctx.who)
    res = flags.run_poc(poc, _run_as(ctx.who.uid, gid, gids))
    status = CONFIRMED if res["proven"] else WARN if res["changed"] or res["notes"] else MANUAL
    ctx.add("tcc_flag", title, status, "; ".join(flags.describe(res)), dict(res, command=poc))


def check_launchd_job(ctx: Ctx) -> None:
    if ctx.finding.get("binary_id"):
        return
    ev = ctx.finding.get("evidence") or {}
    if isinstance(ev, str):
        try:
            ev = json.loads(ev)
        except ValueError:
            ev = {}
    domain = (ev.get("job") or {}).get("domain", "daemon")
    try:
        j = system.parse_launchd_plist(ctx.path, domain, ctx.who, "", ctx.meta.get("sysroot") or "/")
    except Exception as exc:
        j = None
        ctx.add("writable", "Job components still writable by the attacker", MANUAL, "cannot re-parse: %s" % exc)
    if j is None:
        return
    found = list(rules.r_launchd({"path": ctx.path, "launchd_jobs": [j]}))
    if found:
        ctx.add("writable", "Job components still writable by the attacker", CONFIRMED, found[0].detail,
                {"user": j.get("user"), "domain": j.get("domain")})
    else:
        ctx.add("writable", "Job components still writable by the attacker", REFUTED,
                "nothing in the job is writable any more", blocking=True)


def check_inheritance(ctx: Ctx) -> None:
    """Who passes SIP rights to this binary, and what it passes them on to."""
    inh = ctx.inheritance()
    if inh:
        weak = inh["confidence"] in ("medium", "low")
        ctx.add("inherits", "Inherits SIP rights from a heritable parent", INFO if weak else CONFIRMED,
                "%s (depth %d, %s-confidence edge%s)" % (" -> ".join(inh["via"]), inh["depth"], inh["confidence"],
                                                        ": confirm with a trace" if weak else ""), inh)
    try:
        kids = [dict(r) for r in ctx.con.execute(
            "SELECT path, depth, confidence, node_kind FROM sip_inheritors WHERE root_path=? ORDER BY depth, path",
            (ctx.path,))]
    except Exception:
        kids = []
    if kids:
        ctx.add("inheritors", "Processes that inherit its SIP rights", INFO,
                "%d descendant(s): %s" % (len(kids), ", ".join(os.path.basename(k["path"]) for k in kids[:12])),
                {"inheritors": kids[:100]}, commands=["machawkeye sipgraph --root '%s'" % ctx.path])


RULE_CHECKS = {
    "INJ-TASK-PORT": check_task_port,
    "SIP-HERITABLE-SPAWN": check_sip_heritable,
    "FS-LAUNCHD-WRITABLE": check_launchd_job,
}


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------
def resolve_finding(con, key: str) -> List[Dict[str, Any]]:
    allf = views.findings(con, limit=1000000)
    if str(key).isdigit():
        return [f for f in allf if f["id"] == int(key)]
    return [f for f in allf if key in (f["path"] or "") or key == f["rule"]]


def verify_finding(con, finding: Dict[str, Any], opts: Optional[Dict[str, Any]] = None) -> Verification:
    opts = opts or {}
    meta = views.overview(con)["meta"]
    binary = (views.binary(con, str(finding["binary_id"])) if finding.get("binary_id") else None) or {}
    ctx = Ctx(con, finding, binary, meta, opts)
    check_common(ctx)
    if not any(c.blocking and c.status == REFUTED for c in ctx.checks):
        fn = RULE_CHECKS.get(finding["rule"])
        if fn:
            fn(ctx)
        elif finding.get("hint"):
            ctx.add("exploit", "Exploitation steps", MANUAL, finding["hint"])
        if ctx.finding.get("binary_id"):
            check_inheritance(ctx)
        check_fs_activity(ctx)
        check_tcc_flag(ctx)
    check_environment(ctx)

    sev = original_severity(con, finding)
    v = Verification(finding["id"], finding["rule"], finding["path"], sev)
    v.checks = ctx.checks
    v.ts = time.strftime("%Y-%m-%d %H:%M:%S")
    v.os_build = (system.os_info().get("build", "") if not ctx.offline and system.IS_MACOS
                  else (meta.get("os") or {}).get("build", ""))
    blocking = [c for c in ctx.checks if c.blocking and c.status == REFUTED]
    # an *active* test (a probe / trace) actually exercised the behaviour; a confirmed
    # "repro" only means the static precondition (writable/hijackable file, permission state)
    # still holds live — the exploit has not been run.
    active_ok = any(c.status == CONFIRMED and c.id in ("probe", "trace", "probe_tmp", "tcc_flag") for c in ctx.checks)
    repro_ok = any(c.id in ("repro", "writable") and c.status == CONFIRMED for c in ctx.checks)
    if blocking:
        v.verdict, v.severity_after = REFUTED, "info"
        v.summary = "Refuted: " + "; ".join(c.detail or c.title for c in blocking)
    elif ctx.no_impact:
        v.verdict, v.severity_after = REFUTED, "low"
        v.summary = "Preconditions hold but the attacker gains nothing beyond the user: likely no impact"
    elif active_ok:
        v.verdict, v.severity_after = CONFIRMED, sev
        v.summary = "Confirmed on the live system by an active test; finish the PoC and the manual items"
    elif repro_ok:
        v.verdict, v.severity_after = CONFIRMED, sev
        v.summary = ("Preconditions reproduced live (the file is writable/hijackable as modelled) but no exploit "
                     "was executed: build and run the PoC to prove impact before relying on this.")
    else:
        v.verdict = MANUAL
        v.severity_after = _lower(sev) if ctx.platform_block else sev
        v.summary = "Static preconditions hold; %d item(s) need manual work" % sum(
            1 for c in ctx.checks if c.status == MANUAL)
        if ctx.platform_block:
            v.summary += " (severity lowered until a probe shows the task port is usable)"
    return v


def checklist_md(v: Dict[str, Any]) -> List[str]:
    box = {CONFIRMED: "[x]", REFUTED: "[ ] ~~", MANUAL: "[ ]", WARN: "[ ] (!)", INFO: "(i)"}
    out = ["Verdict: **%s** (%s -> %s), %s on build %s" % (v["verdict"], v["severity_before"], v["severity_after"],
                                                          v["ts"], v.get("os_build") or "?"), "",
           v.get("summary", ""), ""]
    for c in v["checks"]:
        mark = box.get(c["status"], "[ ]")
        title = c["title"] + ("~~" if c["status"] == REFUTED else "")
        out.append("- %s %s (%s)%s" % (mark, title, c["status"], (": " + c["detail"]) if c.get("detail") else ""))
        for cmd in c.get("commands") or []:
            out.append("  - `%s`" % cmd)
        for fl in (c.get("evidence") or {}).get("flagged") or []:
            out.append("  - %s `%s %s`%s (euid %s, flags %s)" % (
                fl["severity"].upper(), fl["op"], fl.get("path"),
                (" <- `%s`" % fl["source"]) if fl.get("source") else "", fl.get("euid"),
                ",".join(fl.get("flags") or []) or "-") + ": " + fl["issue"]
                + (" (why: %s)" % fl["why"] if fl.get("why") else ""))
        for r in (c.get("evidence") or {}).get("results") or []:
            if r.get("planted"):
                out.append("  - planted `%s`: touched=%s followed=%s decoy-writes=%s" % (
                    r["path"], r.get("process_touched_path"), r.get("followed_symlink"),
                    ", ".join(r.get("wrote_into_decoy_dir") or []) or "-"))
    return out


def print_verification(v: Verification, ui) -> None:
    color = {CONFIRMED: lambda t: ui.c(t, "32"), REFUTED: lambda t: ui.c(t, "31"), MANUAL: lambda t: ui.c(t, "33"),
             WARN: lambda t: ui.c(t, "33"), INFO: ui.dim}
    print(ui.bold("#%d %s" % (v.finding_id, v.rule)) + "  " + v.path)
    for c in v.checks:
        col = color.get(c.status, str)
        print("  %s %-52s %s" % (col(ICONS[c.status]), c.title, c.detail))
        for cmd in c.commands:
            print("      " + ui.dim("$ " + cmd))
    vc = color.get(v.verdict, str)
    print("  " + ui.bold("verdict: ") + vc(v.verdict) + "   severity %s -> %s" % (v.severity_before, v.severity_after))
    print("  " + v.summary)


if __name__ == "__main__":  # internal: task port probe child
    if len(sys.argv) >= 4 and sys.argv[1] == "--probe-task":
        sys.exit(_probe_main(sys.argv[2:]))
    sys.exit(2)
