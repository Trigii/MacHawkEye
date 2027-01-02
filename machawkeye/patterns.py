"""Rules distilled from historical macOS vulnerabilities.

Each rule turns the way a published bug was found into a check over the facts of
a binary. The bugs behind each rule are listed in :mod:`precedents`; the study is
in docs/METHODOLOGY.md. Same contract as rules.py: a finding is a lead, and its
hint says what to check to tell a real case from a false one.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from .knowledge import REFERENCES, entitlement_truthy
from .precedents import urls_for
from .rules import (BOUNTY, SEVERITY_ORDER, Finding, _bounty, _dangerous_selectors, _escalation_score, _prize_summary,
                    _sev_from_prize, _tcc_or_logic, checks_client_entitlement, rule, sip_power)

# launchd registers only the services in the XPCServices folder of the framework itself
FRAMEWORK_XPC_RE = re.compile(r"\.framework/(?:Versions/[^/]+/)?XPCServices/[^/]+\.xpc$")
SYSTEM_XPC_DIRS = ("/System/Library/Frameworks/", "/System/Library/PrivateFrameworks/", "/System/iOSSupport/",
                   "/Library/Frameworks/")


# --------------------------------------------------------------------------
# Shared facts
# --------------------------------------------------------------------------
def _imports(f) -> Dict[str, List[str]]:
    return f.get("imports") or {}


def _markers(f) -> set:
    return set(f.get("objc_markers") or [])


def _is_server(f) -> bool:
    return ("xpc_server" in _imports(f) or "listener:shouldAcceptNewConnection:" in _markers(f)
            or "initWithMachServiceName:" in _markers(f))


def _is_root(f) -> bool:
    return bool(f.get("run_as_root") or (f.get("suid") and f.get("uid") == 0))


def _serves_clients(f) -> bool:
    return _is_server(f) and bool(f.get("mach_services") or f.get("is_helper_tool"))


def is_sandboxed(f) -> str:
    """Why we believe the program runs in a sandbox, or "" when nothing says so."""
    ents = f.get("entitlements") or {}
    if entitlement_truthy(ents, "com.apple.security.app-sandbox"):
        return "app-sandbox entitlement"
    if entitlement_truthy(ents, "seatbelt-profiles"):
        return "seatbelt-profiles entitlement"
    profile = ((f.get("bundle_info") or {}).get("xpc_service") or {}).get("sandbox_profile")
    if profile:
        return "_SandboxProfile %s" % profile
    if "self_sandbox" in _imports(f):
        return "enters a sandbox itself (%s)" % _imports(f)["self_sandbox"][0].lstrip("_")
    return ""


def _checks_client(f) -> bool:
    m = _markers(f)
    return bool(checks_client_entitlement(f) or "dynamic_code" in _imports(f)
                or m & {"setCodeSigningRequirement:", "setConnectionCodeSigningRequirement:"}
                or any(re.search("Token.*Entitlement", s) and not s.startswith("message: ")
                       for s in f.get("entitlement_checks") or [])
                or any("_xpc_connection_set_peer_" in s for s in _imports(f).get("xpc_audit_token", [])))


def _check_hint(f) -> str:
    """Signs of a client check that do not prove one: enough to lower a lead, not to drop it."""
    allowed = ((f.get("bundle_info") or {}).get("xpc_service") or {}).get("allowed_clients")
    if allowed:
        return "Info.plist lists its clients (_AllowedClients: %s)" % ", ".join(allowed[:3])
    if f.get("entitlement_checks"):
        return "it has code named after a client check (%s)" % ", ".join(f["entitlement_checks"][:3])
    if "view_service" in _imports(f):
        return "it is a view service, made to be started by any app"
    return ""


def _lower(sev: str) -> str:
    return SEVERITY_ORDER[min(SEVERITY_ORDER.index(sev) + 1, SEVERITY_ORDER.index("low"))]


def _refs(rule_id: str, *names: str) -> List[str]:
    return urls_for(rule_id)[:4] + [REFERENCES[n] for n in names]


def _sev_capped(score: int, cap: str) -> str:
    """Severity of the prize, but never above ``cap``: the door still has to be proven."""
    sev = _sev_from_prize(score)
    return max(sev, cap, key=SEVERITY_ORDER.index)


# --------------------------------------------------------------------------
# XPC / IPC
# --------------------------------------------------------------------------
@rule("XPC-SANDBOX-REACH", "Framework XPC service any sandboxed app can start, without a client check")
def r_xpc_sandbox_reach(f):
    svc = (f.get("bundle_info") or {}).get("xpc_service")
    bundle = f.get("bundle") or ""
    if not svc or not f.get("is_bundle_main") or svc["service_type"] != "Application":
        return
    if not any(d in bundle for d in SYSTEM_XPC_DIRS) or not FRAMEWORK_XPC_RE.search(bundle) or not _is_server(f) or _checks_client(f):
        return
    esc, sandbox = _escalation_score(f), is_sandboxed(f)
    danger = _dangerous_selectors(f)
    if sandbox:
        if esc < 50:
            return  # it can do no more than the app that calls it
        # a profile it enters itself is written for its task; the app sandbox leaves its other rights in place
        sev = "low" if "self_sandbox" in _imports(f) else "medium"
    else:
        sev = "high" if esc >= 60 else "medium" if (danger or esc or "unarchive" in _imports(f)) else "low"
    hint = _check_hint(f)
    if hint:
        sev = _lower(sev)
    yield Finding(
        "XPC-SANDBOX-REACH", "Sandboxed apps can start this %sXPC service -> %s"
        % ("" if sandbox else "unsandboxed ", _prize_summary(f) if esc else "outside the sandbox"), sev, "sandbox",
        "ServiceType is Application, so launchd registers the service in the domain of any process that loads its "
        "framework, whatever the app's sandbox profile says about mach-lookup. The program shows no entitlement or "
        "code-signature check of its client%s. %s%s Files it writes are not quarantined unless it does so itself."
        % (", but " + hint if hint else "",
           "It asks about the caller's sandbox (%s): check that every method does, not only some. "
           % _imports(f)["sandbox_check"][0].lstrip("_") if "sandbox_check" in _imports(f) else "",
           "It runs in a sandbox (%s), but holds more than its caller." % sandbox if sandbox else
           "Nothing says it runs in a sandbox."),
        {"service": svc, "sandbox": sandbox, "check_hint": hint, "dangerous_selectors": danger[:30],
         "all_selectors": (f.get("xpc_selectors") or [])[:60], "bundle_id": (f.get("bundle_info") or {}).get("bundle_id")},
        "From a sandboxed test app: [[NSBundle bundleWithPath:@\"<framework>\"] load], then NSXPCConnection "
        "initWithServiceName:. Read listener:shouldAcceptNewConnection: first: the check may live in the framework. "
        "Then look for methods that take a path, a command or an archive.",
        _bounty(f, "sandbox"), _refs("XPC-SANDBOX-REACH", "sandbox"))


@rule("XPC-PATH-CHECK", "XPC client validated through the file at its path, not the running process")
def r_xpc_path_check(f):
    imp = _imports(f)
    if not _serves_clients(f) or "static_code" not in imp:
        return
    if not ("pid_to_path" in imp or "client_pid" in imp or "processIdentifier" in _markers(f)):
        return
    root, esc = _is_root(f), _escalation_score(f)
    if not root and esc < 50:
        return
    dynamic = "dynamic_code" in imp
    calls = f.get("path_check_calls")
    # without a call that turns the PID into a path, the PID is probably only logged
    sev = "low" if dynamic or calls == "apart" or "pid_to_path" not in imp else "high" if root and not f.get("is_apple") else "medium"
    yield Finding(
        "XPC-PATH-CHECK", "XPC client may be identified by its path on disk -> " + _prize_summary(f), sev, "ipc",
        "The server turns the client into a path (%s) and builds a static code object from a path (%s). The file can "
        "be swapped between the check and the decision, and a genuine binary can be left at the path of a process "
        "that is running other code.%s%s"
        % (", ".join(s.lstrip("_") for s in imp.get("pid_to_path") or imp.get("client_pid") or []) or "processIdentifier",
           ", ".join(s.lstrip("_") for s in imp["static_code"]),
           " It also uses SecCodeCopyGuestWithAttributes, which checks the running process: find out which of the two "
           "protects the connection." if dynamic else "",
           {"apart": " The two steps are in functions that do not call each other directly, so they may be unrelated.",
            "together": " Both steps happen in the same function or in one it calls."}.get(calls, "")),
        {"pid_to_path": imp.get("pid_to_path"), "static_code": imp["static_code"], "calls": calls, "dynamic_code": imp.get("dynamic_code"),
         "requirements": f.get("requirement_strings"), "mach_services": f.get("mach_services")},
        "In a disassembler, follow SecStaticCodeCreateWithPath back to where its path comes from. It is a false lead "
        "if the path belongs to a file the program installs, not to the client.",
        _bounty(f, _tcc_or_logic(f)), _refs("XPC-PATH-CHECK", "xpc"))


def _weak_requirement(reqs: List[str]) -> List[str]:
    """Requirements that any Apple-signed / any notarized program meets."""
    return [r for r in reqs if re.fullmatch(r"\s*\(?\s*anchor (?:apple generic|apple|trusted)\s*\)?\s*", r)]


@rule("XPC-WEAK-REQUIREMENT", "Code requirement that any Apple-signed or any Developer ID program meets")
def r_xpc_weak_requirement(f):
    reqs = f.get("requirement_strings") or []
    weak = _weak_requirement(reqs)
    if not weak or not _serves_clients(f) or not (_is_root(f) or _escalation_score(f) >= 50):
        return
    imp, m = _imports(f), _markers(f)
    if not ("dynamic_code" in imp or ("static_code" in imp and ("pid_to_path" in imp or "processIdentifier" in m))
            or m & {"setCodeSigningRequirement:", "setConnectionCodeSigningRequirement:"}
            or any("_xpc_connection_set_peer_" in s for s in imp.get("xpc_audit_token", []))):
        return  # nothing here applies a requirement to a running client: it is used on files
    pinned = [r for r in reqs if r not in weak]
    generic = any("generic" in r or "trusted" in r for r in weak)
    selector = m & {"setCodeSigningRequirement:", "setConnectionCodeSigningRequirement:"}
    on_files = f.get("requirement_calls") == "apart" and not selector  # built far from any check of a running client
    sev = "low" if pinned or on_files else "high" if generic and _is_root(f) else "medium"
    yield Finding(
        "XPC-WEAK-REQUIREMENT", "Client requirement does not name a program -> " + _prize_summary(f), sev, "ipc",
        "The requirement %s accepts %s. Code running inside one of those (a script in an Apple interpreter, an old "
        "version with an injection hole) is accepted as a client.%s"
        % (" / ".join('"%s"' % w.strip() for w in weak),
           "anything signed with a Developer ID" if generic else "every program signed by Apple",
           " Other, narrower requirements are present too: find out which one guards the connection." if pinned else ""),
        {"weak": weak, "other_requirements": pinned, "mach_services": f.get("mach_services")},
        "Find where the requirement string is used. It is a false lead if it checks a file to install, or if an "
        "entitlement of the client is required as well.",
        _bounty(f, "logic"), _refs("XPC-WEAK-REQUIREMENT", "xpc"))


@rule("XPC-TOKEN-RACE", "Connection audit token read outside the message it belongs to (candidate)")
def r_xpc_token_race(f):
    imp = _imports(f)
    if not (_serves_clients(f) and _is_root(f) and "conn_audit_token" in imp and "async_dispatch" in imp):
        return
    if "msg_audit_token" in imp:
        return
    yield Finding(
        "XPC-TOKEN-RACE", "Connection audit token may be read asynchronously", "low", "ipc",
        "xpc_connection_get_audit_token returns the sender of the last message received on the connection. Read from "
        "a dispatch_async block, or while a reply is being parsed, it can belong to a more privileged process. The "
        "program never calls xpc_dictionary_get_audit_token, which reads the sender of one given message.",
        {"imports": ["_xpc_connection_get_audit_token", "_dispatch_async"], "mach_services": f.get("mach_services")},
        "Check whether the call can run outside the event handler. Inside it, or in "
        "listener:shouldAcceptNewConnection:, it is safe and this is a false lead.",
        _bounty(f, "logic"), _refs("XPC-TOKEN-RACE", "xpc"))


@rule("XPC-UNSAFE-DECODE", "Privileged XPC server that decodes objects or evaluates predicates unsafely")
def r_xpc_unsafe_decode(f):
    if not _serves_clients(f) or not (_is_root(f) or _escalation_score(f) >= 60):
        return
    m = _markers(f)
    old = sorted(m & {"unarchiveObjectWithData:", "unarchiveObjectWithFile:", "unarchiveTopLevelObjectWithData:error:"})
    predicate = "allowEvaluation" in m
    if not old and not predicate:
        return
    sev = "low" if _checks_client(f) else "medium"
    what = (["decodes archives without secure coding (%s)" % ", ".join(old)] if old else []) + \
           (["enables evaluation of an NSPredicate it received (allowEvaluation)"] if predicate else [])
    yield Finding(
        "XPC-UNSAFE-DECODE", "XPC server %s" % ("decodes objects unsafely" if old else "evaluates received predicates"),
        sev, "ipc",
        "The server %s. An archive without secure coding can create any class; a predicate is a small language that "
        "calls methods, and its filters have been bypassed before." % " and ".join(what),
        {"selectors": old + (["allowEvaluation"] if predicate else []), "client_check": _checks_client(f),
         "mach_services": f.get("mach_services")},
        "Find out whether the data comes from the client or from a file the attacker can write. It is a false lead if "
        "it only decodes the program's own protected files.",
        _bounty(f, _tcc_or_logic(f)), _refs("XPC-UNSAFE-DECODE", "xpc"))


@rule("IPC-MOUNT-RACE", "Root service that mounts or moves paths after checking them for its client")
def r_mount_race(f):
    imp = _imports(f)
    if not (_serves_clients(f) and _is_root(f)):
        return
    mount, check = imp.get("mount"), imp.get("sandbox_check")
    if not (mount or (check and imp.get("path_move"))):
        return
    if not check and f.get("is_apple") and checks_client_entitlement(f):
        return
    # it asks whether its client may mount, so it mounts for its clients
    sev = "medium" if mount and check and f.get("checks_mount") else "low"
    yield Finding(
        "IPC-MOUNT-RACE", "Root service %s on behalf of clients (check / use race)"
        % ("mounts volumes" if mount else "moves files"), sev, "filesystem",
        "A root service reachable by other programs calls %s%s. If the path is checked first and used later, a "
        "symlink swapped in between sends the operation elsewhere. Mounting over a folder replaces its contents "
        "without writing to it, which has defeated the sandbox, TCC and root-only folders."
        % (", ".join(s.lstrip("_") for s in (mount or imp.get("path_move"))[:4]),
           " and checks the caller's sandbox by path (%s)" % ", ".join(s.lstrip("_") for s in check) if check else ""),
        {"mount": mount, "sandbox_check": check, "path_move": imp.get("path_move"), "mach_services": f.get("mach_services")},
        "Check that the path is resolved in the service (not in the client library), that '..' and symlinks are "
        "refused, and that the mount uses nofollow (mount -k / MNT_NOFOLLOW).",
        _bounty(f, "sandbox" if check else "logic"), _refs("IPC-MOUNT-RACE", "sandbox"))


# --------------------------------------------------------------------------
# Code injection
# --------------------------------------------------------------------------
@rule("INJ-PLUGIN-DIR", "Valuable program that loads plug-ins from a folder and accepts any signature")
def r_plugin_dir(f):
    dirs = [d for d in f.get("plugin_strings") or [] if not d.startswith("/System/")]  # SIP protects those
    if not dirs or not f["lib_validation_off"] or "dlopen" not in _imports(f):
        return
    esc = _escalation_score(f)
    if esc < 50:
        return
    # "/Library/..." needs root; anything else is built from the home folder or found at run time
    root_only = all(d.startswith(("/Library/", "/System/", "/usr/", "/Applications/")) for d in dirs)
    bare = not any("/" in d for d in dirs)  # a name alone does not say where the folder is
    yield Finding(
        "INJ-PLUGIN-DIR", "Plug-in folder + no library validation -> " + _prize_summary(f),
        _sev_capped(esc, "low" if bare else "medium" if root_only else "high"), "injection",
        "The program names plug-in folders (%s) and library validation is off (%s), so a plug-in signed by anyone "
        "runs with its rights.%s" % (", ".join(dirs[:4]), ", ".join(f["lib_validation_off_reasons"]),
                                     " These folders are writable only by root, so the gain is what root cannot do "
                                     "(TCC, SIP)." if root_only else ""),
        {"plugin_dirs": dirs, "library_validation": f["lib_validation_off_reasons"]},
        "Check who can write the folder, then watch the program start: sudo machawkeye verify <id> --trace 30. It is "
        "a false lead if the folder is inside the app bundle.",
        _bounty(f, _tcc_or_logic(f)), _refs("INJ-PLUGIN-DIR", "dylib_hijack"))


@rule("INJ-SAVED-STATE", "App that restores its windows without secure coding")
def r_saved_state(f):
    if not f.get("is_bundle_main") or not (f.get("bundle") or "").endswith(".app") or "appkit_main" not in _imports(f):
        return
    if "applicationSupportsSecureRestorableState:" in _markers(f):
        return
    major = str(f.get("sdk") or "").split(".")[0]
    if not major.isdigit() or not 0 < int(major) < 14:  # AppKit turns it on for apps built with the macOS 14 SDK
        return
    esc = _escalation_score(f)
    if esc < 50:
        return
    yield Finding(
        "INJ-SAVED-STATE", "Saved window state may be decoded unsafely -> " + _prize_summary(f),
        _sev_capped(esc, "medium"), "injection",
        "The app was built with the macOS %s SDK and does not implement applicationSupportsSecureRestorableState:, "
        "so AppKit may decode its saved state without secure coding. Other programs of the same user can write that "
        "state, and the object chain it creates runs with the app's rights." % f["sdk"],
        {"sdk": f["sdk"]},
        "Check ~/Library/Saved Application State/%s.savedState. The public chain was fixed, so this needs a new one."
        % ((f.get("bundle_info") or {}).get("bundle_id") or "<bundle id>"),
        _bounty(f, _tcc_or_logic(f)), _refs("INJ-SAVED-STATE"))


@rule("ENV-PATH-CONTROL", "Valuable program that takes file paths from environment variables")
def r_env_path(f):
    uses = f.get("env_uses") or {}
    names = [n for n in f.get("env_strings") or [] if uses.get(n) != "other"
             and (uses.get(n) == "read" or not n.startswith("DARWIN_"))]  # DARWIN_CACHE_DIR: a sandbox profile parameter
    if not names or "env_read" not in _imports(f):
        return
    # Apple tools mostly read the variables of dyld to pass them on
    read = [n for n in names if uses.get(n) == "read" and not (f.get("is_apple") and n.startswith("DYLD_"))]
    if read:
        names = read
    esc = _escalation_score(f)
    suid = bool(f.get("suid") and f.get("uid") == 0)
    launchable = suid or not f.get("is_daemon")  # nobody but launchd picks the environment of a daemon
    if not launchable or (not suid and f["launch_prize_score"] < 50) or esc < 50:
        return
    yield Finding(
        "ENV-PATH-CONTROL", "Environment variables name files it uses -> " + _prize_summary(f),
        ("high" if suid else "medium") if read else "low", "environment",
        "%s Whoever starts it picks those values. Debug and log variables have been used to write or rename files "
        "with the rights of the program."
        % (("The program reads these variables with getenv(): %s." if read else
            "The program reads the environment and contains names that look like path variables (%s), but was "
            "not seen to use them as its own.") % ", ".join(names[:8])),
        {"variables": names, "read": read},
        "Run it with each variable set to a folder of yours under fs_usage and see what it writes there. Then try a "
        "symlink. It is a false lead if the name is never passed to getenv().",
        _bounty(f, _tcc_or_logic(f)), _refs("ENV-PATH-CONTROL"))


# --------------------------------------------------------------------------
# Entitled tools, SIP, Gatekeeper, launchd
# --------------------------------------------------------------------------
@rule("ENT-CLI-DEPUTY", "Command line tool with powerful entitlements that anyone can run")
def r_cli_deputy(f):
    path = f.get("path") or ""
    if not f.get("is_apple") or f.get("launchd_jobs") or ".app/" in path or ".xpc/" in path:
        return
    if "arg_parsing" not in _imports(f):
        return
    constraints = f.get("launch_constraints") or {}
    if constraints.get("parent") or constraints.get("responsible"):
        return  # only a given parent may start it
    root = bool(f.get("asks_root"))
    paths = [p for p in f.get("path_strings") or [] if p not in ("/dev/null", "/dev/tty")]
    disks = bool(paths) and all(p.startswith("/dev/") for p in paths)
    strong = [p for p in f.get("prizes") or [] if p["weight"] >= 80 and p["source"] in ("entitlement", "tcc-entitlement")]
    if not strong:
        return
    yield Finding(
        "ENT-CLI-DEPUTY", "Entitled command line tool: ask it to do the work -> " + _prize_summary(f),
        "low" if root or disks else "medium", "platform",
        "It takes command line options, holds %s, and nothing limits who starts it. No injection is needed if one of "
        "its options reads, writes, dumps or loads what the caller chooses.%s"
        % (", ".join("%s (%s)" % (p["key"], p["cap"]) for p in strong[:4]),
           " It has a message that asks for root, so the gain may be only what root cannot do (TCC, SIP)." if root else
           " Every path it names is a device, which only root can open." if disks else ""),
        {"entitlements": strong[:8], "asks_root": root, "launch_constraints": constraints},
        "Read its options (man page, usage strings). Look for output files, dumps, plug-in or config paths. Check "
        "first whether it needs root, or refuses callers without an entitlement.",
        _bounty(f, _tcc_or_logic(f)), _refs("ENT-CLI-DEPUTY", "entitlements"))


ROOT_WRITABLE = ("/Library/", "/etc/", "/private/etc/", "/usr/local/", "/opt/", "/Applications/", "/Users/")
SIP_PROTECTED = ("/Library/Apple/", "/Library/SystemMigration/")


@rule("SIP-ROOT-INPUT", "SIP-capable program that uses folders root can write")
def r_sip_root_input(f):
    power = sip_power(f)
    if power not in ("own", "heritable"):
        return
    inputs = [p for p in f.get("path_strings") or [] if p.startswith(ROOT_WRITABLE) and not p.startswith(SIP_PROTECTED)]
    if not inputs:
        return
    spawns = "process_spawn" in _imports(f)
    entitled = _is_server(f) and checks_client_entitlement(f)  # root alone cannot ask it to work
    yield Finding(
        "SIP-ROOT-INPUT", "SIP-capable program reads or runs from folders outside SIP",
        "medium" if power == "heritable" and spawns and not entitled else "low", "sip",
        "It can write SIP-protected places%s and names paths that root can change (%s). SIP exists to stop root, so "
        "root controlling a program, config file or bundle it loads from there is a SIP bypass."
        % (" and so can its children" if power == "heritable" else "", ", ".join(inputs[:6])),
        {"sip_power": power, "paths": inputs[:40], "spawns": spawns},
        "For each path find out what is done with it: a program that is run, a bundle that is loaded, or only a "
        "message. Watch its children with `sudo machawkeye watch` while you use the feature.",
        BOUNTY["logic"] if f.get("is_apple") else BOUNTY["third_party"], _refs("SIP-ROOT-INPUT", "sip"))


ARCHIVE_TOOLS = ("/usr/bin/ditto", "/usr/bin/unzip", "/usr/bin/tar", "/usr/bin/bsdtar", "/usr/bin/aa")


@rule("GK-QUARANTINE-LOSS", "Extracts archives and never mentions quarantine")
def r_quarantine_loss(f):
    imp = _imports(f)
    tools = [p for p in f.get("path_strings") or [] if p.split(" ")[0] in ARCHIVE_TOOLS]
    if "unarchive" not in imp and not (tools and "process_spawn" in imp):
        return
    if "quarantine" in imp or f.get("mentions_quarantine") or not f.get("is_bundle_main"):
        return
    b = f.get("bundle_info") or {}
    if entitlement_truthy(f.get("entitlements") or {}, "com.apple.security.app-sandbox"):
        return  # what a sandboxed app writes is quarantined by the system
    opens = [t for t in b.get("document_types") or [] if re.search(r"zip|archive|tar|gzip|cpio|rar|7z|xar", t, re.I)]
    service = bool(b.get("xpc_service")) and any(d in (f.get("bundle") or "") for d in SYSTEM_XPC_DIRS)
    sev = "medium" if opens or (service and not _checks_client(f)) else "low"
    if service and (_check_hint(f) or "sandbox_check" in imp):
        sev = "low"
    yield Finding(
        "GK-QUARANTINE-LOSS", "Extracted files may lose their quarantine mark", sev, "gatekeeper",
        "The program extracts archives (%s) but has no quarantine call and no com.apple.quarantine string. Gatekeeper "
        "only checks what carries that mark, so an app from a downloaded archive would open without a check."
        % ", ".join([s.lstrip("_") for s in imp.get("unarchive", [])[:3]] + tools[:3]),
        {"unarchive": imp.get("unarchive"), "tools": tools, "archive_types": opens[:10]},
        "Give it a quarantined archive with an app inside and run `xattr -lr` on the result. Include nested archives, "
        "symlinks and very long paths. The library it links may set the mark by itself.",
        _bounty(f, "gatekeeper"), _refs("GK-QUARANTINE-LOSS"))


@rule("FS-DAEMON-IN-APP", "Root daemon whose program lives inside an app in /Applications")
def r_daemon_in_app(f):
    for j in f.get("launchd_jobs") or []:
        swap = j.get("app_swap") or {}
        if not swap or j.get("user") != "root" or f.get("is_apple"):
            continue
        if j.get("spawn_constraint"):
            continue  # launchd refuses a program that is not signed by the same vendor
        by = swap["by"]
        yield Finding(
            "FS-DAEMON-IN-APP", "Root daemon %s runs from an app bundle" % j["label"],
            {"any user": "high", "admin user": "medium"}.get(by, "low"), "filesystem",
            "launchd runs %s as root. %s" % (
                j["program"],
                "%s can move %s away and put another in its place, without touching the program itself."
                % (by.capitalize(), swap["ancestor"]) if by else
                "The bundle cannot be swapped now, but whoever holds that name before the app is installed, or after "
                "it is deleted, decides what runs as root."),
            {"job": {k: j.get(k) for k in ("label", "plist_path", "program", "user", "run_at_load", "keep_alive")},
             "swap": swap},
            "In a VM: rename the app, put a folder with the same path in its place and start the job. macOS may ask for "
            "App Management permission before it lets you change an app.",
            BOUNTY["third_party"], _refs("FS-DAEMON-IN-APP"))


# --------------------------------------------------------------------------
# Scripts run as root (used by the scanner; the checks live in pkgscan)
# --------------------------------------------------------------------------
def script_finding(path: str, jobs: List[Dict[str, Any]], issues: List[Dict[str, Any]]) -> Finding:
    order = ["high", "medium", "low"]
    sev = min((i["severity"] for i in issues), key=order.index)
    return Finding(
        "SCRIPT-ROOT-UNSAFE", "Script run as root uses paths the attacker controls", sev, "filesystem",
        "%s is run as root by %s. %s" % (path, ", ".join(j["label"] for j in jobs[:3]),
                                         " ".join("Line %d: %s." % (i["line"], i["issue"]) for i in issues[:5])),
        {"issues": issues[:30], "jobs": [j["label"] for j in jobs]},
        "Read the lines listed. Pre-create or replace the path as a normal user, then start the job.",
        BOUNTY["logic"] if path.startswith(("/System/", "/usr/libexec/")) else BOUNTY["third_party"],
        _refs("SCRIPT-ROOT-UNSAFE"))
