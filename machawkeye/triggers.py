"""How does a binary get started? Trigger discovery.

Static sources (no execution):

* its launchd job: RunAtLoad / KeepAlive, StartInterval, StartCalendarInterval,
  WatchPaths / QueueDirectories (and whether the attacker can touch them),
  LaunchEvents (notifyd, IOKit, xpc.events...), MachServices / Sockets (on-demand);
* who spawns it: SIP graph / observed exec edges (``machawkeye watch``);
* XPC services: the app / framework that embeds it and the binaries linking that framework;
* who references it: other scanned binaries that contain its path, bundle id,
  file name or one of its mach service names, and how *those* get started.

Each candidate gets a command when there is one, and a safety class:
``auto`` (harmless enough to try unattended: post a notification, open an app,
run a CLI tool with -h, kickstart a gui-domain agent) or ``manual``.

``machawkeye triggers <id|path> --auto`` tries the ``auto`` candidates one by one
under an ``eslogger exec`` watch and reports the first that makes the target run;
verified triggers are stored and reused by ``verify --trace``.
"""
from __future__ import annotations

import json
import mmap
import os
import time
from typing import Any, Dict, List, Optional

from . import system, views

CLI_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/opt/homebrew/bin/")
# CLIs we must never auto-run even with `-h`: they can change the machine's state, take a long
# time, or are the init system itself. They stay listed as candidates but as "manual".
UNSAFE_CLI = {"launchd", "shutdown", "reboot", "halt", "sysdiagnose", "spindump", "rm", "dd", "mkfs",
              "kextload", "kextunload", "csrutil", "nvram", "fdesetup", "diskutil", "pmset", "systemsetup",
              "scutil", "killall", "kill", "pkill", "softwareupdate", "installer", "bless", "tmutil",
              "mount", "umount", "fsck", "purge", "reset", "erase", "nologin", "halt", "init"}
# Apps that are disruptive to pop open unattended.
UNSAFE_APPS = {"Setup Assistant", "Installer", "Installer Progress", "Migration Assistant",
               "Disk Utility", "App Store", "Dock", "ManagedClient", "XProtect", "SystemUIServer",
               "loginwindow", "Finder"}


def _jobs_for(con, b: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = con.execute("SELECT details FROM launchd_jobs WHERE binary_id=? OR program=? OR program=?",
                       (b["id"], b["path"], b.get("realpath") or b["path"])).fetchall()
    return [json.loads(r[0] or "{}") for r in rows]


def _always_running(con, path: str) -> bool:
    """True if the target is a RunAtLoad/KeepAlive launchd daemon.

    Such a daemon is already running, so the eslogger baseline (which only sees *new* execs) never
    observes its self-start, and any "it ran" during a trigger trace is coincidental. We know it is
    reachable at boot/login already, so no discovered trigger should be credited for it."""
    try:
        r = con.execute("SELECT 1 FROM launchd_jobs j LEFT JOIN binaries b ON b.id=j.binary_id "
                        "WHERE (b.path=? OR j.program=?) AND (j.run_at_load=1 OR j.keep_alive=1) LIMIT 1",
                        (path, path)).fetchone()
        return bool(r)
    except Exception:
        return False


SYSROOT = {"v": "/"}


def _launchable(con, path: str, who: system.Principal) -> Optional[Dict[str, Any]]:
    """How the attacker can start ``path`` directly, if at all."""
    sr = SYSROOT["v"]
    if sr not in ("", "/") and path.startswith(sr):
        path = path[len(sr.rstrip("/")):]
    if ".app/Contents/MacOS/" in path:
        app = path.split("/Contents/MacOS/")[0]
        app_name = os.path.basename(app)[:-len(".app")] if app.endswith(".app") else os.path.basename(app)
        safe = app_name not in UNSAFE_APPS
        return {"cmd": "open -a '%s'" % app, "safety": "auto" if safe else "manual", "how": "open the app"}
    if path.startswith(CLI_DIRS):
        safe = os.path.basename(path) not in UNSAFE_CLI
        return {"cmd": "%s -h" % path, "safety": "auto" if safe else "manual", "how": "run the CLI tool"}
    return None


def _references(con, needles: Dict[str, str], exclude: str, limit_files: int = 6000,
                max_hits: int = 40) -> List[Dict[str, Any]]:
    """Scanned binaries whose bytes contain one of ``needles`` (value = description)."""
    enc = {k.encode(): v for k, v in needles.items() if len(k) >= 5}
    out: List[Dict[str, Any]] = []
    if not enc:
        return out
    rows = con.execute("SELECT id, path FROM binaries WHERE filetype IN ('execute', 'dylib', 'bundle') "
                       "ORDER BY is_apple DESC, path LIMIT ?", (limit_files,)).fetchall()
    for r in rows:
        if r["path"] == exclude:
            continue
        try:
            with open(r["path"], "rb") as fh:
                if os.fstat(fh.fileno()).st_size == 0:
                    continue
                with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    hits = [v for n, v in enc.items() if mm.find(n) >= 0]
        except (OSError, ValueError):
            continue
        if hits:
            out.append({"id": r["id"], "path": r["path"], "matches": hits})
            if len(out) >= max_hits:
                break
    return out


def discover(con, key: str, who: Optional[system.Principal] = None, deep: bool = True) -> Dict[str, Any]:
    b = views.binary(con, key)
    if not b:
        raise KeyError("binary %r not found" % key)
    meta = views.overview(con)["meta"]
    SYSROOT["v"] = meta.get("sysroot") or "/"
    if who is None:
        uid = meta.get("principal_uid")
        who = system.Principal.for_uid(uid) if isinstance(uid, int) else system.Principal.current()
        who.base = SYSROOT["v"]
    path = b["path"]
    cands: List[Dict[str, Any]] = []

    def add(source, detail, cmd="", safety="manual", confidence="medium"):
        cands.append({"source": source, "detail": detail, "cmd": cmd, "safety": safety, "confidence": confidence})

    # 0) already verified
    try:
        for r in con.execute("SELECT cmd, source, ts FROM triggers WHERE path=? AND verified=1", (path,)):
            add("verified", "made the target run on %s" % r["ts"], r["cmd"], "auto", "confirmed")
    except Exception:
        pass
    # 1) directly launchable by the attacker
    d = _launchable(con, path, who)
    if d:
        add("direct", d["how"], d["cmd"], d["safety"], "high")
    # 2) launchd
    mach_names: List[str] = []
    for j in _jobs_for(con, b):
        label, domain, user = j.get("label"), j.get("domain", ""), j.get("user", "")
        where = "%s job %s (%s)" % (domain, label, user)
        if j.get("run_at_load") or j.get("keep_alive"):
            add("launchd", where + ": RunAtLoad/KeepAlive, starts at boot/login and is restarted",
                "sudo launchctl kickstart -k system/%s" % label if "daemon" in domain
                else "launchctl kickstart -k gui/%d/%s" % (who.uid, label),
                "manual" if "daemon" in domain else "auto", "high")
        if j.get("start_interval"):
            add("launchd", where + ": runs every %ds" % j["start_interval"], "sleep %d" % j["start_interval"],
                "manual", "high")
        if j.get("start_calendar"):
            add("launchd", where + ": StartCalendarInterval (scheduled)", "", "manual", "high")
        for wp in (j.get("watch_paths") or []) + (j.get("queue_dirs") or []):
            ok, why = (system.can_write_file(wp, who) if os.path.lexists(wp) else system.can_create(wp, who))
            add("launchd", where + ": WatchPaths/QueueDirectories %s%s" % (wp, " (attacker can touch it: %s)" % why
                                                                         if ok else ""),
                "touch '%s'" % wp if ok else "", "manual", "high")
        for stream, names in (j.get("launch_events") or {}).items():
            for n in names or ["<any>"]:
                cmd, safety = "", "manual"
                if stream == "com.apple.notifyd.matching" and n != "<any>":
                    cmd, safety = "notifyutil -p %s" % n, "auto"
                add("launchd", where + ": LaunchEvent %s / %s" % (stream, n), cmd, safety, "high")
        for m in j.get("mach_services") or []:
            mach_names.append(m)
            add("launchd", where + ": on demand when a client connects to mach service %s" % m, "", "manual", "high")
        if j.get("sockets"):
            add("launchd", where + ": socket activation %s" % ", ".join(j["sockets"]), "", "manual", "high")
    # 3) parents: SIP graph / observed
    try:
        for r in con.execute("SELECT parent_path, kind, confidence FROM spawn_edges WHERE child_path=?", (path,)):
            add("parent", "spawned by %s (%s edge)" % (r["parent_path"], r["kind"]), "", "manual",
                {"observed": "confirmed"}.get(r["kind"], r["confidence"]))
        for r in con.execute("SELECT parent_path, args, count FROM exec_observations WHERE child_path IN (?, ?)",
                             (path, b.get("realpath") or path)):
            add("observed", "seen started by %s (%dx) args %s" % (r["parent_path"], r["count"], r["args"]), "",
                "manual", "confirmed")
    except Exception:
        pass
    # 4) XPC service host
    if "/XPCServices/" in path:
        host = path.split("/XPCServices/")[0]
        parts = host.split("/")
        cont = next((p for p in reversed(parts) if p.endswith((".framework", ".app"))), "")
        if cont.endswith(".app"):
            app = "/".join(parts[:parts.index(cont) + 1])
            add("xpc-host", "XPC service of %s: launched when the app connects to it" % app, "open -a '%s'" % app,
                "auto", "medium")
        elif cont:
            name = cont[:-len(".framework")]
            rows = con.execute("SELECT DISTINCT b.path FROM dylibs d JOIN binaries b ON b.id=d.binary_id "
                               "WHERE d.raw LIKE ? AND b.filetype='execute' LIMIT 25",
                               ("%/" + cont + "/%",)).fetchall()
            for r in rows:
                l2 = _launchable(con, r[0], who)
                add("xpc-host", "XPC service of %s.framework, linked by %s" % (name, r[0]),
                    l2["cmd"] if l2 else "", l2["safety"] if l2 else "manual", "low")
    # 5) who references it
    if deep:
        needles = {path: "path", os.path.basename(path): "file name"}
        if b.get("realpath") and b["realpath"] != path:
            needles[b["realpath"]] = "path"
        if b.get("bundle_id") and not (b.get("bundle") or "").endswith(".framework"):
            needles[b["bundle_id"]] = "bundle id"
        if b.get("bundle") and not b["bundle"].endswith(".framework"):
            needles[b["bundle"]] = "bundle path"  # a framework path matches every client of the framework
        for m in mach_names:
            needles[m] = "mach service " + m
        if len(os.path.basename(path)) < 6 or os.path.basename(path) in ("helper", "daemon", "agent", "service"):
            needles.pop(os.path.basename(path), None)  # too generic: false positives
        for ref in _references(con, needles, path):
            l2 = _launchable(con, ref["path"], who)
            strong = any(m != "file name" for m in ref["matches"])
            add("reference", "%s contains its %s" % (ref["path"], ", ".join(ref["matches"])),
                l2["cmd"] if l2 else "", l2["safety"] if l2 else "manual", "medium" if strong else "low")
    order = {"confirmed": 0, "high": 1, "medium": 2, "low": 3}
    cands.sort(key=lambda c: (order.get(c["confidence"], 9), c["safety"] != "auto"))
    seen, uniq = set(), []
    for c in cands:
        k = (c["source"], c["detail"])
        if k not in seen:
            seen.add(k)
            uniq.append(c)
    return {"path": path, "candidates": uniq}


def auto(con, key: str, seconds: int = 12, who: Optional[system.Principal] = None,
         max_tries: int = 8, deep: bool = False) -> Dict[str, Any]:
    """Try the ``auto`` candidates under an eslogger exec watch; store the ones that start the target.

    ``deep`` controls the (slow) scan of other binaries for references; the automated flow
    leaves it off because launchd / direct-launch candidates fire most targets and the
    reference scan re-reads thousands of binaries per target.

    A short no-trigger **baseline** runs first: a target that starts on its own during the
    baseline (busy system daemons like ``mds``/``storagekitd``) is self-starting, so a later
    "it ran" is coincidental and is *not* stored as a verified trigger.
    """
    from . import fstrace
    from .verify import _principal_ids, _run_as
    info = discover(con, key, who, deep=deep)
    path = info["path"]
    if who is None:
        who = system.Principal.current()
    gid, gids = _principal_ids(who)
    demote = _run_as(who.uid, gid, gids)
    cands = [c for c in info["candidates"] if c["safety"] == "auto" and c["cmd"]][:max_tries]
    tried = []
    self_starts = False
    always_on = _always_running(con, path)
    info["always_running"] = always_on
    if cands and not always_on:
        base = fstrace.run_trace(path, min(seconds, 8), None, who, demote, events=["exec", "fork"])
        self_starts = fstrace.started(base) and not base.get("error")
        info["self_starts"] = self_starts
    for c in cands:
        if always_on:
            # no trace can credit a trigger here, so skip the (slow) run and say why
            tried.append({"cmd": c["cmd"], "source": c["source"], "started_target": True, "credited": False,
                          "self_starts": True, "error": "always-running RunAtLoad/KeepAlive daemon: "
                          "already up, so any start during a trace is coincidental", "parents": []})
            continue
        res = fstrace.run_trace(path, seconds, c["cmd"], who, demote, events=["exec", "fork"])
        started = fstrace.started(res) and not res.get("error")
        # credit the candidate only if the target does not start on its own
        ok = started and not self_starts
        tried.append({"cmd": c["cmd"], "source": c["source"], "started_target": started, "credited": ok,
                      "self_starts": self_starts, "error": res.get("error", ""), "parents": res.get("parents", [])})
        if ok:
            con.execute("INSERT OR REPLACE INTO triggers VALUES (?,?,?,?,?)",
                        (path, c["cmd"], c["source"], 1, time.strftime("%Y-%m-%d %H:%M:%S")))
            con.commit()
            break
    info["tried"] = tried
    return info


def idle_job(con, path: str, uid: int) -> Optional[str]:
    """launchctl service target of a job we may start to trace ``path``, or None.

    Only jobs that already start on their own (boot, interval) or for any client that connects
    (MachServices) qualify, and callers start them without ``-k``: a running service is never restarted."""
    if os.path.basename(path) in UNSAFE_CLI:
        return None
    b = con.execute("SELECT id, path, realpath FROM binaries WHERE path=?", (path,)).fetchone()
    if not b:
        return None
    for j in sorted(_jobs_for(con, dict(b)), key=lambda j: "daemon" not in (j.get("domain") or "")):
        if not j.get("label") or not (j.get("run_at_load") or j.get("keep_alive") or j.get("start_interval")
                                      or j.get("mach_services")):
            continue
        return ("system/%s" if "daemon" in (j.get("domain") or "") else "gui/%d/%%s" % uid) % j["label"]
    return None


def best(con, path: str) -> Optional[str]:
    try:
        r = con.execute("SELECT cmd FROM triggers WHERE path=? AND verified=1 ORDER BY ts DESC LIMIT 1",
                        (path,)).fetchone()
        return r[0] if r else None
    except Exception:
        return None
