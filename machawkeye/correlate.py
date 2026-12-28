"""Attack-path correlation: thinking like a senior macOS operator.

The scanner emits one finding per *fact* (a hijackable dylib here, a writable
launchd plist there, a SIP-heritable daemon somewhere else). An operator does
not read findings one by one: they pick a **target** worth owning (what do I
*get*?), then the **easiest door** into it (how do I get code running there?),
and the **path that connects the two** (how does it even run, and who can make
it run?).

This module does exactly that, purely from the scan database (so it works
offline, on an IPSW copy, and in CI). For every valuable binary it assembles an
:class:`AttackPath`:

    door(s)  ->  [ reachability / SIP inheritance pivots ]  ->  prize

* **prize**        root, SIP bypass, a TCC grant, a task port, strong
                   entitlements -- read from the binary's prize model.
* **doors**        the finding(s) that get attacker code into it (dylib hijack,
                   DYLD_INSERT, Electron fuse, task port, weak XPC server,
                   writable file...), ranked by how easy each one is.
* **reachability** how the target gets started (launchd RunAtLoad/KeepAlive/
                   interval, an on-demand mach service, a directly launchable
                   app/CLI, a stored verified trigger) -- i.e. whether the
                   attacker can actually *fire* the door.
* **SIP pivots**   if the target inherits ``rootless.install.heritable`` from a
                   parent (the Floro ``system_installd -> shove`` shape), the
                   whole inheritance chain is spliced in as pivots.

Each path carries a correlated severity, a confidence (folding in any
:mod:`verify` verdict already stored) and a score used for ranking, plus the
concrete ``machawkeye`` commands that confirm it. :mod:`auto` runs those
commands for you; this module never executes anything.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import verify, views
from .rules import SEVERITY_ORDER, SEVERITY_SCORE

# --------------------------------------------------------------------------
# Door model: which rules are an *entry* (get code running) and how easy each is
# --------------------------------------------------------------------------
# ease 0-100: a plain filesystem write the attacker already can do is easiest; a
# race or a protocol you must reverse is hardest.
DOORS: Dict[str, Dict[str, Any]] = {
    "FS-LAUNCHD-WRITABLE":   {"label": "write the launchd job (plist/program/arg)", "ease": 95, "kind": "fs-write"},
    "FS-WRITABLE-PRIV-BINARY": {"label": "replace the privileged binary on disk", "ease": 95, "kind": "fs-write"},
    "SIP-INHERITOR-WRITABLE": {"label": "replace the attacker-writable file in the SIP chain", "ease": 90,
                               "kind": "fs-write"},
    "INJ-ELECTRON":          {"label": "inject JavaScript via Electron fuses", "ease": 80, "kind": "inject"},
    "INJ-DYLIB-HIJACK":      {"label": "plant/replace a hijackable dylib", "ease": 75, "kind": "inject"},
    "INJ-DYLD-INSERT":       {"label": "DYLD_INSERT_LIBRARIES (library validation off)", "ease": 70, "kind": "inject"},
    "SUID-NONAPPLE":         {"label": "abuse the setuid-root binary", "ease": 65, "kind": "suid"},
    "INJ-RELOCATE-HIJACK":   {"label": "copy the binary next to a malicious dylib", "ease": 60, "kind": "inject"},
    "SIP-INHERITOR-INTERPRETER": {"label": "control the interpreter env/args in the SIP chain", "ease": 55,
                                  "kind": "env"},
    "AUTH-WEAK-RULE":        {"label": "use the weak authorization right", "ease": 55, "kind": "auth"},
    "SIP-FLAG-OPS":          {"label": "win the flag/xattr race (Floro pattern)", "ease": 45, "kind": "race"},
    "FS-TMP-RACE":           {"label": "win the predictable-temp-path race (symlink/TOCTOU)", "ease": 45,
                              "kind": "race"},
    "INJ-TASK-PORT":         {"label": "take the task port (get-task-allow)", "ease": 45, "kind": "inject"},
    "INJ-DLOPEN":            {"label": "feed a dylib to a runtime dlopen", "ease": 40, "kind": "inject"},
    "IPC-TCC-DEPUTY":        {"label": "drive it as a confused deputy (URL/AppleScript/doc/XPC)", "ease": 40,
                              "kind": "ipc"},
    "XPC-CLIENT-CHECK":      {"label": "call the under-validated XPC methods", "ease": 35, "kind": "ipc"},
    "XPC-PRIV-METHODS":      {"label": "call the privileged XPC methods", "ease": 30, "kind": "ipc"},
    "FS-DAEMON-IN-APP":      {"label": "swap the app bundle the root daemon runs from", "ease": 70, "kind": "fs-write"},
    "INJ-PLUGIN-DIR":        {"label": "drop a plug-in in the folder it loads from", "ease": 65, "kind": "inject"},
    "SANDBOX-MACH-REACH":    {"label": "call the mach service from a sandboxed app", "ease": 50, "kind": "ipc"},
    "XPC-SANDBOX-REACH":     {"label": "call the framework XPC service from a sandboxed app", "ease": 50, "kind": "ipc"},
    "ENV-PATH-CONTROL":      {"label": "point its environment variables at your files", "ease": 45, "kind": "env"},
    "XPC-WEAK-REQUIREMENT":  {"label": "connect from a program its loose requirement accepts", "ease": 40, "kind": "ipc"},
    "XPC-PATH-CHECK":        {"label": "pass the client check with another file at your path", "ease": 35, "kind": "ipc"},
    "XPC-UNSAFE-DECODE":     {"label": "send it a crafted archive or predicate", "ease": 30, "kind": "ipc"},
    "IPC-MOUNT-RACE":        {"label": "swap the path between its check and its use", "ease": 30, "kind": "race"},
    "INJ-SAVED-STATE":       {"label": "plant saved window state", "ease": 25, "kind": "inject"},
    "SANDBOX-EXCEPTIONS":    {"label": "abuse the sandbox exception once inside", "ease": 25, "kind": "sandbox"},
}
# context rules: they sharpen a path but are not an entry on their own
CONTEXT_RULES = {"SIP-HERITABLE-SPAWN", "PLATFORM-NO-LAUNCH-CONSTRAINTS", "INFO-PRIVILEGED-SHELL",
                 "INFO-DYLD-ENV-CMD", "INFO-UNSIGNED-ROOT", "XPC-TOKEN-RACE", "ENT-CLI-DEPUTY", "SIP-ROOT-INPUT",
                 "GK-QUARANTINE-LOSS", "SCRIPT-ROOT-UNSAFE"}

REDIRECTABLE_WRITE = 10  # extra ease when the code shows a temp path opened for writing through links


def _redirectable_write(finding: Dict[str, Any]) -> bool:
    uses = (finding.get("evidence") or {}).get("uses") or {}
    return any(c["kind"] == "write" and not c.get("gated") for u in uses.values() for c in u["uses"])


CONF_ORDER = ["confirmed", "high", "medium", "low", "none"]


def _worse_conf(a: str, b: str) -> str:
    ia = CONF_ORDER.index(a) if a in CONF_ORDER else len(CONF_ORDER)
    ib = CONF_ORDER.index(b) if b in CONF_ORDER else len(CONF_ORDER)
    return a if ia >= ib else b


def _worst_sev(a: str, b: str) -> str:
    """The *higher* severity of the two (critical beats info)."""
    ia = SEVERITY_ORDER.index(a) if a in SEVERITY_ORDER else len(SEVERITY_ORDER)
    ib = SEVERITY_ORDER.index(b) if b in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return a if ia <= ib else b


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------
@dataclass
class Entry:
    finding_id: int
    rule: str
    label: str
    title: str
    severity: str
    ease: int
    kind: str
    verdict: str = ""
    detail: str = ""
    note: str = ""        # e.g. "equivalent copy tested elsewhere" for a sibling of a verified door
    outcome: str = ""     # how its live trace ended (verify.OUTCOMES), "" if it was never traced
    outcome_text: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Step:
    kind: str          # "pivot" | "reach"
    label: str
    confidence: str = "medium"
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AttackPath:
    target: str
    is_apple: bool
    prize: str                       # bucket, e.g. "root", "SIP bypass", "TCC"
    prize_caps: List[str]
    prize_score: int
    entries: List[Entry]
    pivots: List[Step]
    reachability: Dict[str, Any]
    severity: str
    confidence: str
    verdict: str                     # rolled-up verification verdict ("" if none)
    score: float
    finding_ids: List[int]
    next_commands: List[str]
    identifier: str = ""             # code-signing identifier, for de-duping near-identical targets
    team_id: str = ""                # signing team id; groups a vendor's many copies (e.g. .NET)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d

    @property
    def headline(self) -> str:
        door = self.entries[0].label if self.entries else "reach it"
        return "%s  ->  %s" % (door, self.prize)


# --------------------------------------------------------------------------
# Prize / reachability / SIP helpers (DB only)
# --------------------------------------------------------------------------
def _prize(facts: Dict[str, Any], run_as_root: bool, suid_root: bool,
           inherits_sip: bool) -> Tuple[str, List[str], int]:
    """(bucket, capabilities, score) summarising what owning the binary gives."""
    prizes = facts.get("prizes") or []
    caps: List[str] = []
    for p in prizes:
        if p["cap"] not in caps:
            caps.append(p["cap"])
    score = facts.get("prize_score", 0) or 0
    low = " ".join(caps).lower()
    if inherits_sip or "sip bypass" in low:
        bucket = "SIP bypass"
    elif suid_root or run_as_root or "root" in low:
        bucket = "root"
    elif any(c.lower().startswith("tcc") for c in caps):
        bucket = "TCC"
    elif facts.get("get_task_allow"):
        bucket = "task port / code execution"
    elif caps:
        bucket = "private entitlements"
    else:
        bucket = "code execution"
    return bucket, caps[:8], int(score)


def _gui_uid(uid: Optional[int]) -> str:
    # Use the scanned attacker uid; the suggested command is run without a shell, so
    # a literal $(id -u) would not expand (it split into `gui/$(id` + `-u)/...`).
    return str(uid) if isinstance(uid, int) else "$(id -u)"


def _reachability(con, path: str, binary_id: Optional[int], uid: Optional[int] = None) -> Dict[str, Any]:
    """How the target gets started, from the DB alone (no process scanning)."""
    out: Dict[str, Any] = {"how": [], "trigger": None, "confidence": "low", "auto_triggerable": False}

    def note(text, conf, trigger=None, auto=False):
        out["how"].append(text)
        out["confidence"] = _best_conf(out["confidence"], conf)
        if trigger and not out["trigger"]:
            out["trigger"] = trigger
        out["auto_triggerable"] = out["auto_triggerable"] or auto

    # a verified trigger beats everything
    try:
        r = con.execute("SELECT cmd FROM triggers WHERE path=? AND verified=1 ORDER BY ts DESC LIMIT 1",
                        (path,)).fetchone()
        if r:
            note("verified trigger: %s" % r[0], "confirmed", r[0], auto=True)
    except Exception:
        pass
    # launchd jobs
    if binary_id is not None:
        for j in con.execute("SELECT label, domain, user, run_at_load, keep_alive, details FROM launchd_jobs "
                             "WHERE binary_id=? OR program=?", (binary_id, path)):
            det = {}
            try:
                det = json.loads(j["details"] or "{}")
            except ValueError:
                pass
            dom, label = j["domain"] or "daemon", j["label"]
            if j["run_at_load"] or j["keep_alive"]:
                trig = ("sudo launchctl kickstart -k system/%s" % label if "daemon" in dom
                        else "launchctl kickstart -k gui/%s/%s" % (_gui_uid(uid), label))
                note("launchd %s %s: RunAtLoad/KeepAlive (starts at boot/login, restarted)" % (dom, label),
                     "high", trig, auto=False)
            if det.get("start_interval"):
                note("launchd %s: runs every %ds" % (label, det["start_interval"]), "high")
            if det.get("start_calendar"):
                note("launchd %s: scheduled (StartCalendarInterval)" % label, "high")
            for wp in (det.get("watch_paths") or []) + (det.get("queue_dirs") or []):
                note("launchd %s: WatchPaths/QueueDirectories %s" % (label, wp), "high")
    # on-demand mach services
    svcs = [r[0] for r in con.execute("SELECT DISTINCT name FROM mach_services WHERE binary_id=?",
                                      (binary_id,))] if binary_id is not None else []
    if svcs:
        note("on demand when a client connects to mach service(s): %s" % ", ".join(svcs[:4]), "high")
        out["mach_services"] = svcs
    # directly launchable
    if ".app/Contents/MacOS/" in path:
        app = path.split("/Contents/MacOS/")[0]
        note("the app can be opened directly", "high", "open -a '%s'" % app, auto=True)
    elif path.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/opt/homebrew/bin/")):
        note("CLI tool the attacker can run directly", "high", "'%s' -h" % path, auto=True)
    elif "/XPCServices/" in path:
        note("XPC service: started when its host app/framework connects", "medium")
    if not out["how"]:
        out["how"].append("no launchd job / mach service / direct launch found: find who runs it")
        out["confidence"] = "low"
    return out


def _best_conf(a: str, b: str) -> str:
    ia = CONF_ORDER.index(a) if a in CONF_ORDER else len(CONF_ORDER)
    ib = CONF_ORDER.index(b) if b in CONF_ORDER else len(CONF_ORDER)
    return a if ia <= ib else b


def _sip_pivots(con, path: str) -> List[Step]:
    try:
        r = con.execute("SELECT root_path, depth, via, confidence FROM sip_inheritors WHERE path=? "
                        "ORDER BY CASE confidence WHEN 'confirmed' THEN 0 WHEN 'high' THEN 1 "
                        "WHEN 'medium' THEN 2 ELSE 3 END, depth LIMIT 1", (path,)).fetchone()
    except Exception:
        return []
    if not r:
        return []
    via = []
    try:
        via = json.loads(r["via"] or "[]")
    except ValueError:
        pass
    chain = " -> ".join(os.path.basename(p) for p in via) if via else os.path.basename(r["root_path"])
    return [Step("pivot", "inherits SIP rights: %s" % chain, r["confidence"],
                 {"root": r["root_path"], "via": via, "depth": r["depth"]})]


# --------------------------------------------------------------------------
# Correlation
# --------------------------------------------------------------------------
def _group_findings(con, min_severity: str) -> Dict[str, List[Dict[str, Any]]]:
    """Findings that are an *entry*, grouped by the target they get you into."""
    sev = SEVERITY_ORDER[: SEVERITY_ORDER.index(min_severity) + 1]
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for f in views.findings(con, severity=sev, limit=100000):
        if f["rule"] not in DOORS:
            continue
        if (f.get("verdict") or "") == "false-positive":
            continue
        key = f["path"]
        if not f.get("binary_id"):
            # job-level writable launchd: target is the program the job runs, if we scanned it
            prog = _job_program(con, f["path"])
            if prog:
                key = prog
        groups.setdefault(key, []).append(f)
    return groups


def _refuted_doors(con, binary_id: Optional[int], seeded: set) -> List["Entry"]:
    """Door findings on this binary that a verify pass already *refuted*.

    A refuted finding drops to ``info`` severity and ``false-positive`` status, so it falls out
    of the live door set entirely -- after ``auto --active`` the path would show no sign the door
    was tried. We re-attach them (struck through, bottom of the list) so a tested-and-closed door
    reads as closed, not as never-looked-at. They never seed a path on their own.
    """
    if not binary_id:
        return []
    try:
        rows = con.execute("SELECT id, rule, title, severity, detail FROM findings "
                           "WHERE binary_id=? AND status='false-positive'", (binary_id,)).fetchall()
    except Exception:
        return []
    out: List[Entry] = []
    for r in rows:
        r = dict(r)
        if r["rule"] not in DOORS or r["id"] in seeded:
            continue
        d = DOORS[r["rule"]]
        out.append(Entry(r["id"], r["rule"], d["label"], r["title"], r["severity"], d["ease"],
                         d["kind"], "false-positive", (r.get("detail") or "")[:300]))
    return out


def _job_for_plist(con, plist_path: str) -> Optional[Dict[str, Any]]:
    try:
        r = con.execute("SELECT label, domain, user, run_at_load, keep_alive, details FROM launchd_jobs "
                        "WHERE plist_path=? LIMIT 1", (plist_path,)).fetchone()
    except Exception:
        return None
    return dict(r) if r else None


def _reachability_from_job(job: Dict[str, Any], base: Dict[str, Any],
                           uid: Optional[int] = None) -> Dict[str, Any]:
    det = {}
    try:
        det = json.loads(job.get("details") or "{}")
    except (ValueError, TypeError):
        pass
    dom, label = job.get("domain") or "daemon", job.get("label") or "?"
    how = list(base.get("how", []))
    how = [h for h in how if not h.startswith("no launchd")]
    conf = base.get("confidence", "low")
    trig = base.get("trigger")
    if job.get("run_at_load") or job.get("keep_alive"):
        how.insert(0, "launchd %s %s: RunAtLoad/KeepAlive (starts at boot/login, restarted)" % (dom, label))
        conf = _best_conf(conf, "high")
        trig = trig or ("sudo launchctl kickstart -k system/%s" % label if "daemon" in dom
                        else "launchctl kickstart -k gui/%s/%s" % (_gui_uid(uid), label))
    elif det.get("start_interval"):
        how.insert(0, "launchd %s: runs every %ds" % (label, det["start_interval"]))
        conf = _best_conf(conf, "high")
    else:
        how.insert(0, "launchd %s %s job" % (dom, label))
        conf = _best_conf(conf, "medium")
    return {"how": how or ["launchd job"], "trigger": trig, "confidence": conf,
            "auto_triggerable": base.get("auto_triggerable", False)}


def _job_program(con, plist_path: str) -> Optional[str]:
    try:
        r = con.execute("SELECT program FROM launchd_jobs WHERE plist_path=? AND program!='' LIMIT 1",
                        (plist_path,)).fetchone()
    except Exception:
        r = None
    if r and r[0]:
        b = con.execute("SELECT path FROM binaries WHERE path=? OR realpath=?", (r[0], r[0])).fetchone()
        return b[0] if b else None
    return None


def attack_paths(con, min_severity: str = "medium", limit: int = 200,
                 db_path: Optional[str] = None) -> List[AttackPath]:
    """Correlate findings into ranked attack paths (read-only, DB only).

    ``db_path`` (if given) is woven into the suggested commands as ``-d <db>`` so
    they act on this scan and not the default database.
    """
    try:
        meta = views.overview(con)["meta"]
    except Exception:
        meta = {}
    uid = meta.get("principal_uid")
    uid = uid if isinstance(uid, int) else None
    paths: List[AttackPath] = []
    outcomes = verify.outcomes(con)
    for target, findings in _group_findings(con, min_severity).items():
        b = views.binary(con, target)
        facts = (b or {}).get("facts") or {}
        bid = b["id"] if b else None
        run_as_root = bool((b or {}).get("run_as_root"))
        suid_root = bool((b or {}).get("suid") and facts.get("uid") == 0)
        pivots = _sip_pivots(con, target)
        inherits = bool(pivots)
        job = None if b else _job_for_plist(con, target)
        if job is not None:
            domain = job.get("domain") or "daemon"
            if "daemon" in domain:
                bucket, caps, pscore = "root", ["root (launchd %s)" % domain], 80
            else:  # agents run as the user who logs in, never as root
                bucket, caps, pscore = "user session", ["code in every user's session (launchd %s)" % domain], 30
        else:
            bucket, caps, pscore = _prize(facts, run_as_root, suid_root, inherits)

        entries: List[Entry] = []
        for f in findings:
            d = DOORS[f["rule"]]
            ease = d["ease"] + (REDIRECTABLE_WRITE if _redirectable_write(f) else 0)
            entries.append(Entry(f["id"], f["rule"], d["label"], f["title"], f["severity"], ease, d["kind"],
                                 f.get("verdict") or "", (f.get("detail") or "")[:300]))
        entries.extend(_refuted_doors(con, bid, {e.finding_id for e in entries}))
        for e in entries:
            o = outcomes.get(e.finding_id)
            if o:
                e.outcome, e.outcome_text = o["code"], o["text"]
                if e.verdict not in ("confirmed", "false-positive"):
                    e.note = "tested: " + verify.OUTCOMES[o["code"]]
        entries.sort(key=lambda e: (-_confirm_rank(e.verdict), -e.ease,
                                     SEVERITY_ORDER.index(e.severity) if e.severity in SEVERITY_ORDER else 9))

        reach = _reachability(con, target, bid, uid)
        if pivots and pivots[0].evidence.get("root"):
            # started by hand the target inherits nothing: what counts is how the root of the chain starts
            root = pivots[0].evidence["root"]
            rb = con.execute("SELECT id FROM binaries WHERE path=?", (root,)).fetchone()
            reach = _reachability(con, root, rb[0] if rb else None, uid)
            reach["how"] = ["via %s: %s" % (os.path.basename(root), h) for h in reach["how"]]
        if job is not None:
            reach = _reachability_from_job(job, reach, uid)

        severity = "info"
        for e in entries:
            severity = _worst_sev(severity, e.severity)
        verdict = _rollup_verdict(entries)
        confidence = _path_confidence(entries, reach, pivots, verdict)
        score = _score(entries, reach, pivots, pscore, verdict, severity)
        cmds = _next_commands(target, entries, reach, pivots, db_path)

        paths.append(AttackPath(
            target=target, is_apple=bool((b or {}).get("is_apple")), prize=bucket, prize_caps=caps,
            prize_score=pscore, entries=entries, pivots=pivots, reachability=reach, severity=severity,
            confidence=confidence, verdict=verdict, score=round(score, 1),
            finding_ids=[e.finding_id for e in entries], next_commands=cmds,
            identifier=(b or {}).get("identifier") or "",
            team_id=(b or {}).get("team_id") or ""))
    annotate_siblings(paths)  # may demote copies whose door was ruled out on a sibling
    paths.sort(key=lambda p: (-_confirm_rank(p.verdict), -p.score))
    return paths[:limit]


def _confirm_rank(verdict: str) -> int:
    return {"confirmed": 2}.get(verdict, 1 if verdict in ("", "manual", "new", "investigating") else 0)


def _rollup_verdict(entries: List[Entry]) -> str:
    if any(e.verdict == "confirmed" for e in entries):
        return "confirmed"
    if any(e.verdict == "" for e in entries):
        return ""  # at least one door is still open
    if entries and all(e.verdict == "false-positive" for e in entries):
        return "false-positive"  # every door tested and ruled out
    return ""


def _path_confidence(entries: List[Entry], reach: Dict[str, Any], pivots: List[Step], verdict: str) -> str:
    if verdict == "confirmed":
        return "confirmed"
    conf = "medium"
    if entries and entries[0].ease >= 75:
        conf = "high"
    conf = _worse_conf(conf, reach.get("confidence", "low"))
    for p in pivots:
        conf = _worse_conf(conf, p.confidence)
    return conf


def _score(entries: List[Entry], reach: Dict[str, Any], pivots: List[Step], pscore: int,
           verdict: str, severity: str) -> float:
    # Severity leads: a critical path must never sink below a richer medium one, or the
    # most serious leads (e.g. task-port criticals) drop out of the top N and `auto` never
    # probes them. Prize, door ease, reachability and pivots order paths *within* a tier.
    s = SEVERITY_SCORE.get(severity, 0) * 10.0
    s += pscore * 0.5
    if entries:
        s += entries[0].ease * 0.3
    s += {"confirmed": 25, "high": 15, "medium": 8, "low": 2, "none": 0}.get(reach.get("confidence", "low"), 0)
    if reach.get("auto_triggerable"):
        s += 8
    if pivots:
        s += 15 + (10 if pivots[0].confidence in ("confirmed", "high") else 0)
    live = sum(1 for e in entries if e.verdict != "false-positive")
    if live > 1:
        s += min(12, 3 * (live - 1))  # several independent live doors = more robust
    if verdict == "confirmed":
        s *= 1.4
    return s


def _next_commands(target: str, entries: List[Entry], reach: Dict[str, Any], pivots: List[Step],
                   db_path: Optional[str] = None) -> List[str]:
    # Carry the scan's own database into every command, or they would read and write the
    # default machawkeye.db instead of the scan the paths came from.
    d = (" -d '%s'" % db_path) if db_path and db_path != "machawkeye.db" else ""
    cmds: List[str] = []
    best = entries[0] if entries else None
    fid = best.finding_id if best else None
    if best and best.rule == "INJ-TASK-PORT":
        cmds.append("sudo machawkeye verify%s %d --probe" % (d, fid))
    elif best and (best.kind in ("race", "fs-write", "env") or any(pivots)):
        trig = reach.get("trigger")
        if not reach.get("auto_triggerable"):
            cmds.append("sudo machawkeye triggers%s '%s' --auto" % (d, target))
        cmds.append("sudo machawkeye verify%s %d --trace 30 --probe-tmp%s"
                    % (d, fid, (" --trigger-cmd '%s'" % trig) if trig else ""))
    elif fid is not None:
        cmds.append("machawkeye verify%s %d" % (d, fid))
    if pivots:
        cmds.append("machawkeye sipgraph%s --root '%s'" % (d, pivots[0].evidence.get("root", target)))
    cmds.append("machawkeye show%s '%s'" % (d, target))
    if fid is not None:
        cmds.append("machawkeye report%s --finding %d" % (d, fid))
    seen, uniq = set(), []
    for c in cmds:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return uniq


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------
_COPY_HASH = re.compile(r"[-_.][0-9a-f]{8,}$", re.I)


def _product(ident: str) -> str:
    """A signing identifier with its per-copy hash stripped, e.g. ``dotnet-55554944`` -> ``dotnet``.

    macOS ships many identical copies of a vendor's binary (the ~13 .NET copies), each with a
    unique hash tacked onto an otherwise-shared identifier. Stripping that groups the copies while
    keeping genuinely different products of the same vendor apart (unlike grouping by team alone).
    """
    s, prev = ident or "", None
    while s != prev:
        prev, s = s, _COPY_HASH.sub("", s)
    return s


def group_key(path: "AttackPath", rule: str) -> Tuple[str, str, str]:
    """Identity of a path for de-duping the active budget: prize + door + which product.

    Keyed on the hash-stripped signing identifier (then team, then target) so a vendor's many
    identical copies share one slot, without collapsing two distinct products of that vendor.
    """
    base = _product(path.identifier) or path.team_id or path.target
    return (path.prize, rule, base)


def annotate_siblings(paths: List[AttackPath]) -> None:
    """Mark an open door whose equivalent (same product + door) was already tested on a sibling.

    After ``auto --active`` probes one of a vendor's copies, the other copies still carry the same
    door wide open. They are distinct binaries, so we do not call them refuted -- we note that an
    equivalent door was tested elsewhere, so the list does not read as untouched."""
    tested: Dict[Tuple[str, str, str], str] = {}
    for p in paths:
        for e in p.entries:
            if e.verdict in ("confirmed", "false-positive"):
                tested[group_key(p, e.rule)] = e.verdict
    for p in paths:
        ruled_out = False
        for e in p.entries:
            if e.verdict:
                continue
            seen = tested.get(group_key(p, e.rule))
            if seen:
                e.note = "equivalent copy %s elsewhere" % (
                    "confirmed" if seen == "confirmed" else "tested & ruled out")
                ruled_out = ruled_out or seen == "false-positive"
        # a copy whose easiest actionable door was already ruled out on a sibling is a weaker lead
        # than an untouched one of the same severity: nudge it down so fresh leads surface first.
        if ruled_out:
            p.score = round(max(0.0, p.score - 2.0), 1)


def summary(paths: List[AttackPath]) -> Dict[str, Any]:
    by_sev: Dict[str, int] = {}
    confirmed = refuted_doors = 0
    outcomes: Dict[str, int] = {}
    for p in paths:
        for e in p.entries:
            if e.outcome:
                outcomes[e.outcome] = outcomes.get(e.outcome, 0) + 1
        by_sev[p.severity] = by_sev.get(p.severity, 0) + 1
        if p.verdict == "confirmed":
            confirmed += 1
        refuted_doors += sum(1 for e in p.entries if e.verdict == "false-positive")
    return {"total": len(paths), "confirmed": confirmed, "refuted_doors": refuted_doors,
            "tested": sum(outcomes.values()), "outcomes": outcomes,
            "by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_ORDER if by_sev.get(s)}}


def render_text(paths: List[AttackPath], ui, limit: int = 40, verbose: bool = False) -> None:
    if not paths:
        print(ui.dim("no attack paths correlated (try a lower --min-severity, or scan first)"))
        return
    s = summary(paths)
    verified = []
    if s["confirmed"]:
        verified.append("%d confirmed" % s["confirmed"])
    if s["refuted_doors"]:
        verified.append("%d door%s tested & ruled out" % (s["refuted_doors"], "" if s["refuted_doors"] == 1 else "s"))
    open_tests = [(k, n) for k, n in s["outcomes"].items() if k not in ("confirmed", "refuted")]
    if open_tests:
        verified.append("%d tested without a verdict" % sum(n for _, n in open_tests))
    print(ui.bold("Attack paths: ") + "%d (%s)  %s" % (
        s["total"], ", ".join(verified) if verified else "none verified yet",
        "  ".join("%s %d" % (ui.sev(k).strip(), v) for k, v in s["by_severity"].items())))
    print()
    for i, p in enumerate(paths[:limit], 1):
        vmark = ui.c(" [CONFIRMED]", "1;92") if p.verdict == "confirmed" else (
            ui.c(" [false-positive]", "31") if p.verdict == "false-positive" else "")
        print("%s %s %s%s" % (ui.sev(p.severity), ui.dim("#%02d" % i), ui.bold(p.headline), vmark))
        print("      target   %s%s" % (p.target, ui.dim("  [Apple]") if p.is_apple else ""))
        print("      prize    %s%s" % (p.prize, ui.dim("  (%s)" % ", ".join(p.prize_caps[:5]) if p.prize_caps else "")))
        print("      doors    " + "; ".join(
            "%s%s%s" % (e.label,
                        {"confirmed": ui.c(" ✓", "32"), "false-positive": ui.c(" ✗", "31")}.get(e.verdict, ""),
                        ui.dim(" (%s)" % e.note) if e.note else "")
            for e in p.entries[:4]))
        for st in p.pivots:
            print("      pivot    %s %s" % (st.label, ui.dim("(%s)" % st.confidence)))
        print("      runs     %s %s" % ("; ".join(p.reachability.get("how", [])[:2]),
                                        ui.dim("(%s)" % p.reachability.get("confidence"))))
        print("      confidence %s   score %s" % (p.confidence, p.score))
        if verbose:
            for c in p.next_commands:
                print("        " + ui.dim("$ " + c))
        print()
    tested = [(p, e) for p in paths for e in p.entries if e.outcome]
    if tested:
        print(ui.bold("Live tests: ") + ", ".join(
            "%d %s" % (n, verify.OUTCOMES[k]) for k, n in sorted(s["outcomes"].items(), key=lambda x: -x[1])))
        for p, e in tested:
            print("  #%-5d %-28s %s" % (e.finding_id, os.path.basename(p.target)[:28], e.outcome_text))
        leads = [e.finding_id for _, e in tested if e.outcome == "lead"]
        if leads:
            print(ui.dim("  all operations of a test: machawkeye report --finding %d" % leads[0]))
        if s["outcomes"].get("no-data"):
            print(ui.dim("  a test with no usable trace rules nothing out: the target has to run while it is traced"))


def render_markdown(paths: List[AttackPath], limit: int = 100) -> str:
    out: List[str] = ["# MacHawkEye correlated attack paths", ""]
    s = summary(paths)
    out.append("**%d paths** (%d confirmed). By severity: %s" % (
        s["total"], s["confirmed"], ", ".join("%s %d" % (k, v) for k, v in s["by_severity"].items()) or "-"))
    out.append("")
    for i, p in enumerate(paths[:limit], 1):
        tag = " ✅ CONFIRMED" if p.verdict == "confirmed" else ""
        out.append("## %d. [%s] %s%s" % (i, p.severity.upper(), p.headline, tag))
        out.append("")
        out.append("- **Target:** `%s`%s" % (p.target, " _(Apple)_" if p.is_apple else ""))
        out.append("- **Prize:** %s%s" % (p.prize, (" — " + ", ".join(p.prize_caps)) if p.prize_caps else ""))
        out.append("- **Doors (easiest first):**")
        for e in p.entries:
            v = {"confirmed": " ✅", "false-positive": " ❌"}.get(e.verdict, "")
            note = " _(%s)_" % e.note if e.note else ""
            out.append("  - `%s` (#%d, %s, ease %d)%s — %s%s" % (e.rule, e.finding_id, e.severity, e.ease, v, e.label, note))
        if p.pivots:
            out.append("- **Pivots:**")
            for st in p.pivots:
                out.append("  - %s _(%s)_" % (st.label, st.confidence))
        out.append("- **How it runs:** %s _(%s)_" % ("; ".join(p.reachability.get("how", [])),
                                                      p.reachability.get("confidence")))
        out.append("- **Confidence:** %s · **Score:** %s" % (p.confidence, p.score))
        out.append("- **Confirm it:**")
        for c in p.next_commands:
            out.append("  - `%s`" % c)
        out.append("")
    return "\n".join(out)
