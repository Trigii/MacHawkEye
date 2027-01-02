"""Which system services can a sandboxed app really call, and which of them are worth reading?

The answer comes from macOS, not from the text of the profile: a small test app is compiled, signed with the App
Sandbox entitlement and asked (``sandbox_check``) about every mach service of the scan. Conditions, imports and deny
rules of the profile are all applied. Nothing is looked up or started, so no service receives anything.

Two copies of the app run: one with the App Sandbox alone, one that also has the entitlements any developer may add
(network, camera, contacts...). ``--pid`` asks about a running process instead, such as a WebContent process.

XPC services inside frameworks are not listed here: they live in the domain of each app (rule XPC-SANDBOX-REACH).
"""
from __future__ import annotations

import json
import os
import plistlib
import shutil
import subprocess
import tempfile
from typing import Any, Dict, Iterable, List, Optional

from . import db as dbm
from . import patterns, rules, system
from .rules import PATH_METHOD_RE, SEVERITY_ORDER, Finding

BASE, PUBLIC = "app", "app+public entitlements"
RULE = "SANDBOX-MACH-REACH"
BUNDLE_ID = "com.example.mhe.sandbox-probe"
NOBODY = "com.example.mhe.no-such-service"  # control: a sandboxed process may not look this up

PUBLIC_ENTITLEMENTS = ["com.apple.security." + e for e in (
    "network.client", "network.server", "device.audio-input", "device.camera", "device.microphone", "device.usb",
    "device.bluetooth", "print", "personal-information.addressbook", "personal-information.calendars",
    "personal-information.location", "personal-information.photos-library", "files.user-selected.read-write",
    "files.downloads.read-write", "assets.pictures.read-write", "assets.music.read-write", "assets.movies.read-write")]

SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int sandbox_check(pid_t, const char *, int, ...);
/* stdin: "n NAME" (mach service) or "p PID" (is that process sandboxed?); argv[1]: process to ask about */
int main(int argc, char **argv) {
    pid_t pid = argc > 1 ? atoi(argv[1]) : getpid();
    char line[2048];
    printf("p\t%d\t%d\n", pid, sandbox_check(pid, NULL, 0));
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        if (line[0] == 'p')
            printf("p\t%s\t%d\n", line + 2, sandbox_check(atoi(line + 2), NULL, 0));
        else  /* 2 = global name, 0x40000000 = do not log a denial */
            printf("n\t%s\t%d\n", line + 2, sandbox_check(pid, "mach-lookup", 2 | 0x40000000, line + 2));
    }
    return 0;
}
"""


class ReachError(Exception):
    pass


# --------------------------------------------------------------------------
# Asking macOS
# --------------------------------------------------------------------------
def parse(text: str) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {"n": {}, "p": {}}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0] in out:
            out[parts[0]][parts[1]] = int(parts[2])
    return out


def _tool(cmd: List[str]) -> None:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReachError("%s: %s" % (cmd[0], exc))
    if p.returncode:
        raise ReachError("%s failed: %s" % (cmd[0], (p.stderr or p.stdout).strip()[:400]))


def build_probe(folder: str, name: str, entitlements: Iterable[str]) -> str:
    """Compile and sign one probe. With no entitlements it runs outside the sandbox."""
    src, info, ent = (os.path.join(folder, n) for n in ("probe.c", "Info.plist", name + ".entitlements"))
    with open(src, "w") as fh:
        fh.write(SOURCE)
    with open(info, "wb") as fh:
        plistlib.dump({"CFBundleIdentifier": BUNDLE_ID, "CFBundleName": "mhe-probe"}, fh)
    with open(ent, "wb") as fh:
        plistlib.dump({e: True for e in entitlements}, fh)
    exe = os.path.join(folder, name)
    _tool(["/usr/bin/clang", "-o", exe, src, "-Wl,-sectcreate,__TEXT,__info_plist," + info])
    _tool(["/usr/bin/codesign", "-f", "-s", "-", "--entitlements", ent, exe])
    return exe


def ask(exe: str, names: Iterable[str] = (), pids: Iterable[int] = (), about: Optional[int] = None,
        run_as: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, int]]:
    text = "".join("n %s\n" % n for n in names) + "".join("p %d\n" % p for p in pids)
    try:
        p = subprocess.run([exe] + ([str(about)] if about else []), input=text, capture_output=True, text=True,
                           timeout=60, cwd="/", **(run_as or {}))
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReachError("the test app did not run: %s" % exc)
    if p.returncode:
        raise ReachError("the test app ended with code %d: %s" % (p.returncode, p.stderr.strip()[:300]))
    return parse(p.stdout)


def allowed(answers: Dict[str, Dict[str, int]], who: str) -> List[str]:
    """Names the process may look up, after checking that the answers can be trusted."""
    asked = next(iter(answers["p"].values()), -1)
    if asked != 1:
        raise ReachError("%s does not run in a sandbox (sandbox_check says %d)" % (who, asked))
    if answers["n"].get(NOBODY) != 1:
        raise ReachError("%s may look up any name: the answers say nothing" % who)
    return sorted(n for n, r in answers["n"].items() if r == 0)


def live(names: List[str], pid: Optional[int] = None, run_as: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """{"reach": {who: [names]}, "sandboxed": {program path: bool}} on this Mac."""
    if not system.IS_MACOS:
        raise ReachError("this needs macOS: only the system can say what its sandbox allows")
    folder = tempfile.mkdtemp(prefix="mhe-reach-")
    names = sorted({n for n in names if n and "\n" not in n}) + [NOBODY]
    try:
        os.chmod(folder, 0o755)
        reach: Dict[str, List[str]] = {}
        outside = build_probe(folder, "outside", [])
        if pid:
            reach["pid %d" % pid] = allowed(ask(outside, names, about=pid, run_as=run_as), "process %d" % pid)
        else:
            sandbox = ["com.apple.security.app-sandbox"]
            for who, ents in ((BASE, sandbox), (PUBLIC, sandbox + PUBLIC_ENTITLEMENTS)):
                exe = build_probe(folder, "public" if who == PUBLIC else "base", ents)
                reach[who] = allowed(ask(exe, names, run_as=run_as), "the test app")
        procs = system.running_processes()
        by_pid = {p["pid"]: path for path, ps in procs.items() for p in ps}
        state = ask(outside, pids=by_pid, run_as=run_as)["p"]
        sandboxed: Dict[str, bool] = {}
        for p, r in state.items():  # one process of the program without a sandbox is enough
            if int(p) in by_pid and r in (0, 1):
                sandboxed[by_pid[int(p)]] = sandboxed.get(by_pid[int(p)], True) and r == 1
        return {"reach": reach, "sandboxed": sandboxed}
    finally:
        shutil.rmtree(folder, ignore_errors=True)


# --------------------------------------------------------------------------
# Ranking
# --------------------------------------------------------------------------
def services(con) -> List[Dict[str, Any]]:
    return [dict(r) for r in con.execute(
        "SELECT m.name, m.domain, m.user, m.binary_id, j.program, j.disabled, b.path, b.facts, bu.details "
        "FROM mach_services m LEFT JOIN launchd_jobs j ON j.id=m.job_id LEFT JOIN binaries b ON b.id=m.binary_id "
        "LEFT JOIN bundles bu ON bu.path=b.bundle ORDER BY m.name")]


def judge(f: Dict[str, Any], sandboxed: Optional[bool] = None) -> Dict[str, Any]:
    """What a program behind a reachable service has to offer, and what speaks against it."""
    imports, selectors = f.get("imports") or {}, f.get("xpc_selectors") or []
    own = patterns.is_sandboxed(f)
    if sandboxed is not None:  # seen on the running process: better than reading the file
        own = own or "runs in a sandbox" if sandboxed else ""
    gain = rules._escalation_score(f)
    root = bool(f.get("run_as_root"))
    inputs = []
    paths = [s for s in selectors if PATH_METHOD_RE.search(s)]
    if paths:
        inputs.append("methods that take a location (%s)" % ", ".join(paths[:3]))
    # without a C listener of its own, the strings come from events that launchd sends
    if f.get("location_keys") and "message_string" in imports and "own_listener" in imports:
        inputs.append("plain messages with a location (%s)" % ", ".join(list(f["location_keys"])[:3]))
    if "unarchive" in imports:
        inputs.append("it extracts archives")
    if "message_port" in imports:
        inputs.append("CFMessagePort messages, which do not say who sent them")
    checks = [s for s in rules.client_check_signs(f) if not s.startswith("a sandbox")]
    if patterns._checks_client(f):
        checks.append("a check of the client's entitlement or signature")
    if "sandbox_check" in imports:
        checks.append("a question about the client's own sandbox")
    if "msg_audit_token" in imports:
        checks.append("the audit token of each message")
    if own and gain < 50:
        sev = "info"  # it can do little more than the app that calls it
    elif not inputs or not (root or gain >= 50 or not own):
        sev = "info"
    elif checks or own:
        sev = "low"
    else:
        sev = "medium"
    return {"severity": sev, "gain": gain, "root": root, "sandbox": own, "inputs": inputs, "checks": checks,
            "mig": "mig_server" in imports,
            "prize": rules._prize_summary(f) if gain else ("root" if root else "outside the sandbox")}


def rank(con, reach: Dict[str, List[str]], sandboxed: Optional[Dict[str, bool]] = None) -> Dict[str, Any]:
    """Reachable services grouped by the program that serves them, best leads first."""
    who_of: Dict[str, str] = {}
    for who, names in reach.items():  # BASE comes first and wins: it needs nothing else
        for n in names:
            who_of.setdefault(n, who)
    programs: Dict[str, Dict[str, Any]] = {}
    unknown = []
    for s in services(con):
        if s["name"] not in who_of:
            continue
        if not s["path"]:
            unknown.append({"name": s["name"], "program": s["program"] or ""})
            continue
        p = programs.get(s["path"])
        if p is None:
            f = json.loads(s["facts"] or "{}")
            f["bundle_info"] = json.loads(s["details"] or "{}") if s["details"] else {}
            p = programs[s["path"]] = dict(judge(f, (sandboxed or {}).get(s["path"], (sandboxed or {}).get(f.get("realpath")))), path=s["path"],
                                           binary_id=s["binary_id"], user=s["user"], services={}, facts=f,
                                           disabled=True)
        p["services"][s["name"]] = who_of[s["name"]]
        p["disabled"] = p["disabled"] and bool(s["disabled"])
    out = list(programs.values())
    jobs = {r[0]: r[1] for r in con.execute("SELECT program, COUNT(DISTINCT label) FROM launchd_jobs GROUP BY program")}
    for p in out:
        # one program, several services: a check that is there for one of them says nothing about the others
        p["jobs"] = jobs.get(p["path"], 1)
        p["partial"] = p["jobs"] > 1 and bool(p["checks"])
        if p["disabled"] and p["severity"] == "medium":
            p["severity"] = "low"
    out.sort(key=lambda p: (SEVERITY_ORDER.index(p["severity"]), not p["partial"], not p["root"], -p["gain"], p["path"]))
    return {"programs": out, "unknown": unknown, "counts": {w: len(n) for w, n in reach.items()}}


def finding(p: Dict[str, Any]) -> Finding:
    f = p["facts"]
    who = "any sandboxed app" if BASE in p["services"].values() else "a sandboxed app with ordinary entitlements"
    return Finding(
        RULE, "Sandboxed apps can call this %s without a visible check -> %s"
        % ("root service" if p["root"] else "service", p["prize"]), p["severity"], "sandbox",
        "macOS lets %s look up %s. It accepts %s, and the program shows no check of its client."
        % (who, ", ".join(sorted(p["services"])[:4]), "; ".join(p["inputs"])),
        {"services": p["services"], "inputs": p["inputs"], "gain": p["gain"], "root": p["root"],
         "sandbox": p["sandbox"], "all_selectors": (f.get("xpc_selectors") or [])[:60]},
        "Read how it accepts a connection: the check may live in a framework. Then call the methods that take a "
        "location from a sandboxed test app, and see whether the result lands outside its container.",
        rules._bounty(f, "sandbox"), [rules.REFERENCES["sandbox"], rules.REFERENCES["xpc"]])


def store(con, reach: Dict[str, List[str]], ranked: Dict[str, Any], sandboxed: Optional[Dict[str, bool]] = None) -> int:
    """Keep the answers and replace the findings of an earlier run. Returns how many findings there are."""
    con.executemany("DELETE FROM sandbox_reach WHERE who=?", [(w,) for w in reach])
    con.executemany("INSERT INTO sandbox_reach VALUES (?,?)", [(n, w) for w, names in reach.items() for n in names])
    if sandboxed:
        dbm.set_meta(con, "sandboxed", sandboxed)  # asked on the running processes: `surface` uses it
    n = 0
    if BASE in reach:
        old = {r[0]: (r[1], r[2]) for r in con.execute("SELECT path, status, notes FROM findings WHERE rule=?", (RULE,))}
        con.execute("DELETE FROM findings WHERE rule=?", (RULE,))
        for p in ranked["programs"]:
            if p["severity"] == "medium":
                dbm.insert_findings(con, p["binary_id"], p["path"], [finding(p).to_dict()])
                n += 1
        # a triage mark made by hand survives
        con.executemany("UPDATE findings SET status=?, notes=? WHERE rule=? AND path=?",
                        [(s, t, RULE, path) for path, (s, t) in old.items()])
    con.commit()
    return n
