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
processes start suspended and are killed, canary symlinks are cleaned up. A traced
service that is not running is started with ``launchctl kickstart`` (never ``-k``: a
running one is not restarted). On a
non-macOS host or an offline sysroot the active step is skipped automatically,
so steps 1-3, 5-6 (the correlation brain) run anywhere and in CI.
"""
from __future__ import annotations

from dataclasses import asdict
from typing import Any, Callable, Dict, List, Optional

from . import correlate, db, system, views


def _active_opts_for(entry) -> Optional[Dict[str, Any]]:
    """verify options suited to a door, or None if the door has no safe unattended test."""
    if entry is None:
        return None
    if entry.rule == "INJ-TASK-PORT":
        return {"probe": True, "trace": 0, "trigger_cmd": None, "probe_tmp": False}
    if entry.kind in ("fs-write", "race", "env") or entry.rule.startswith("SIP-"):
        return {"probe": False, "trace": 30, "trigger_cmd": None, "probe_tmp": True, "start_job": True}
    return None  # ipc / inject-dylib / dyld-insert etc.: no safe unattended active test yet


def _pick_active_door(path, is_root: bool):
    """The first door of ``path`` that has an active test we can run now (entry, opts), or None.

    A path's easiest door is often one with no unattended test (e.g. DYLD_INSERT); we must
    still probe its *other* doors (e.g. a task port on the same binary) instead of skipping
    the whole path. Trace-based tests need root, so without root we look past them.
    """
    for e in path.entries:
        if e.verdict:  # already decided (confirmed or refuted) -- don't re-run it
            continue
        opts = _active_opts_for(e)
        if opts is None:
            continue
        if opts.get("trace") and not is_root:
            continue
        return e, opts
    return None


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
        budget = opts.get("active_limit", 15)
        seen = set()  # don't spend the budget on near-identical clones (e.g. many .NET copies)
        for p in paths:
            if verified >= budget:
                break
            if p.verdict:  # already decided in a previous run
                continue
            picked = _pick_active_door(p, is_root)
            if picked is None:  # no door on this path has a test we can run now
                continue
            entry, vopts = picked
            # group a vendor's many near-identical copies (e.g. ~13 .NET binaries whose signing
            # identifier carries a per-copy hash) so they don't eat the budget, without collapsing
            # two distinct products of the same vendor.
            key = correlate.group_key(p, entry.rule)
            if key in seen:
                continue
            seen.add(key)
            if vopts.get("trace") and p.reachability.get("auto_triggerable") is False:
                try:
                    log("  discovering a trigger for %s..." % p.target)
                    triggers.auto(con, p.target, seconds=opts.get("trigger_secs", 12))
                except Exception as exc:
                    log("  trigger discovery failed: %s" % exc)
            try:
                for f in verify.resolve_finding(con, str(entry.finding_id)):
                    log("  verifying #%d %s (%s)..." % (f["id"], f["rule"],
                                                        "probe" if vopts.get("probe") else "trace"))
                    v = verify.verify_finding(con, f, vopts)
                    verify.save(con, v, vopts)
                    o = verify.outcome(v.verdict, [asdict(c) for c in v.checks])
                    log("    -> %s" % (o["text"] if o else v.summary))
                    verified += 1
            except Exception as exc:
                log("  verify failed for #%s: %s" % (entry.finding_id, exc))
        paths = correlate.attack_paths(con, min_severity=min_sev, limit=opts.get("limit", 200), db_path=db_path)
        log("re-correlated after %d verification(s)" % verified)

    return {"paths": paths, "verified": verified, "active": active,
            "summary": correlate.summary(paths)}
