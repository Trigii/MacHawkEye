"""Autonomous hunt: run the whole workflow so the operator types nothing.

``machawkeye auto`` chains the steps a red teamer would run by hand into one
command:

1. **scan** the system (or reuse an existing database with ``--no-scan``);
2. **build the SIP inheritance graph** (``sipgraph``);
3. **correlate** findings into ranked attack paths (:mod:`correlate`);
4. **auto-verify** the top paths *on a live Mac* when ``--active`` is given:
   for each path it discovers a trigger (``triggers --auto``) and runs the
   right harmless probe for the door -- a suspended-spawn ``task_for_pid`` for
   task-port doors, a read-only ``eslogger`` trace (with canary symlinks) for
   filesystem / race / SIP doors -- storing the verdict;
5. **re-correlate** so confirmed paths rise and refuted ones drop, and
6. print the ranked paths (and optionally open the dashboard).

Only step 4 touches the live system, it is opt-in (``--active``), and it reuses
:mod:`verify`'s existing *harmless* tests: nothing is modified, spawned
processes start suspended and are killed, canary symlinks are cleaned up. On a
non-macOS host or an offline sysroot the active step is skipped automatically,
so steps 1-3, 5-6 (the correlation brain) run anywhere and in CI.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from . import correlate, db, system, views


def _active_opts_for(entry) -> Optional[Dict[str, Any]]:
    """verify options suited to a door, or None to skip active tests for it."""
    if entry is None:
        return None
    if entry.rule == "INJ-TASK-PORT":
        return {"probe": True, "trace": 0, "trigger_cmd": None, "probe_tmp": False}
    if entry.kind in ("fs-write", "race", "env") or entry.rule.startswith("SIP-"):
        return {"probe": False, "trace": 30, "trigger_cmd": None, "probe_tmp": True}
    return None  # ipc / inject-dylib etc.: no safe unattended active test yet


def run(con, opts: Dict[str, Any], log: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    """Build the graph, correlate, optionally auto-verify, re-correlate. Returns a summary."""
    log = log or (lambda s: None)
    from . import sipgraph

    log("building SIP inheritance graph...")
    try:
        sipgraph.build(con)
    except Exception as exc:  # a graph failure must not sink the whole hunt
        log("sipgraph skipped: %s" % exc)

    min_sev = opts.get("min_severity", "medium")
    db_path = opts.get("db_path")
    paths = correlate.attack_paths(con, min_severity=min_sev, limit=opts.get("limit", 200), db_path=db_path)
    log("correlated %d attack paths" % len(paths))

    verified = 0
    offline = (views.overview(con)["meta"].get("sysroot") or "/") not in ("", "/")
    active = bool(opts.get("active")) and system.IS_MACOS and not offline
    if opts.get("active") and not active:
        log("--active ignored: needs a live macOS host (not an offline sysroot)")
    if active:
        import os
        from . import triggers, verify
        is_root = os.getuid() == 0
        if not is_root:
            log("NOTE: not running as root. eslogger traces (the --trace checks) need `sudo` and Full Disk "
                "Access for your terminal, so they will be skipped; only read-only and task-port probes run. "
                "Re-run with `sudo` for the full active pass.")
        top = paths[: opts.get("active_limit", 15)]
        for p in top:
            if p.verdict:  # already decided in a previous run
                continue
            best = p.entries[0] if p.entries else None
            vopts = _active_opts_for(best)
            if vopts is None:
                continue
            if vopts.get("trace") and not is_root:
                continue  # an eslogger trace without root would only fail; don't waste minutes on it
            if vopts.get("trace") and p.reachability.get("auto_triggerable") is False:
                try:
                    log("  discovering a trigger for %s..." % p.target)
                    triggers.auto(con, p.target, seconds=opts.get("trigger_secs", 12))
                except Exception as exc:
                    log("  trigger discovery failed: %s" % exc)
            try:
                for f in verify.resolve_finding(con, str(best.finding_id)):
                    log("  verifying #%d %s (%s)..." % (f["id"], f["rule"],
                                                        "probe" if vopts.get("probe") else "trace"))
                    v = verify.verify_finding(con, f, vopts)
                    verify.save(con, v, vopts)
                    verified += 1
            except Exception as exc:
                log("  verify failed for #%s: %s" % (best.finding_id, exc))
        paths = correlate.attack_paths(con, min_severity=min_sev, limit=opts.get("limit", 200), db_path=db_path)
        log("re-correlated after %d verification(s)" % verified)

    return {"paths": paths, "verified": verified, "active": active,
            "summary": correlate.summary(paths)}
