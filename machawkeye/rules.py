"""Attack-path rules engine.

Each binary is scored on two axes, the way an operator thinks:

* **prize**  - what you gain by running code inside it (entitlements, TCC
  grants, root, SIP bypass...).
* **doors**  - how you get code into it (DYLD_INSERT_LIBRARIES, dylib
  hijacking, Electron, task port, writable files, weak XPC servers...).

Rules combine both and emit findings with severity, evidence, a "how to
verify" hint and the Apple Security Bounty bucket it could map to. Add a rule
by writing a function decorated with ``@rule`` that yields ``Finding``s.
"""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Tuple

from .codescan import SHARED_ROOTS, is_fixed_shared_path
from .knowledge import (BOUNTY, DANGEROUS_SELECTOR_WORDS, REFERENCES, TCC_SERVICES, entitlement_truthy,
                        lookup_entitlement, tcc_services_in_entitlements)

SEVERITY_SCORE = {"critical": 95, "high": 75, "medium": 50, "low": 25, "info": 5}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    category: str
    detail: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    hint: str = ""
    bounty: str = ""
    refs: List[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return SEVERITY_SCORE[self.severity]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["score"] = self.score
        return d


RULES: List[Tuple[str, str, Callable]] = []


def rule(rule_id: str, description: str):
    def deco(fn):
        RULES.append((rule_id, description, fn))
        fn.rule_id = rule_id
        return fn
    return deco


# --------------------------------------------------------------------------
# Derived facts
# --------------------------------------------------------------------------
def _sev_from_prize(p: int, floor: str = "low") -> str:
    """Severity for a prize score, never below ``floor`` (it is a minimum, not a cap)."""
    if p >= 85:
        s = "critical"
    elif p >= 60:
        s = "high"
    elif p >= 35:
        s = "medium"
    else:
        s = "low"
    return s if SEVERITY_ORDER.index(s) <= SEVERITY_ORDER.index(floor) else floor


def derive(f: Dict[str, Any]) -> Dict[str, Any]:
    """Compute prize / door facts. Mutates and returns ``f``."""
    ents: Dict[str, Any] = f.get("entitlements") or {}
    platform = bool(f.get("platform_binary"))
    hardened = bool(f.get("hardened_runtime"))
    suid_sgid = bool(f.get("suid") or f.get("sgid"))
    private_ents = any(k.startswith("com.apple.private.") or k.startswith("com.apple.rootless.") for k in ents)

    lv_off_reasons = []
    if entitlement_truthy(ents, "com.apple.security.cs.disable-library-validation"):
        lv_off_reasons.append("disable-library-validation")
    if entitlement_truthy(ents, "com.apple.private.security.clear-library-validation"):
        lv_off_reasons.append("clear-library-validation (needs csops call)")
    if f.get("signed") is not None and not hardened and not f.get("lv_flag") and not platform:
        lv_off_reasons.append("no hardened runtime / library validation")
    dyld_reasons = []
    if entitlement_truthy(ents, "com.apple.security.cs.allow-dyld-environment-variables"):
        dyld_reasons.append("allow-dyld-environment-variables")
    elif (not hardened and not f.get("restrict_flag") and not f.get("restrict_segment") and not suid_sgid
          and not (platform and ents) and not private_ents):
        dyld_reasons.append("not hardened / not restricted")
    gta = entitlement_truthy(ents, "com.apple.security.get-task-allow") or "get-task-allow" in (f.get("cs_flag_names") or [])

    # ---- prize --------------------------------------------------------------
    prizes: List[Dict[str, Any]] = []
    tcc_ent = tcc_services_in_entitlements(ents)
    for k, v in ents.items():
        if k.startswith("com.apple.private.tcc.allow") and tcc_ent:
            continue  # the concrete services are scored below
        hit = lookup_entitlement(k)
        if hit and hit[0] > 0 and entitlement_truthy(ents, k):
            prizes.append({"weight": hit[0], "cap": hit[1], "source": "entitlement", "key": k})
        if k == "keychain-access-groups" and isinstance(v, list) and "*" in v:
            prizes.append({"weight": 80, "cap": "ALL keychain items", "source": "entitlement", "key": k})
    for svc in tcc_ent:
        w, cap = TCC_SERVICES.get(svc, (30, svc))
        prizes.append({"weight": w, "cap": "TCC " + cap, "source": "tcc-entitlement", "key": svc})
    for g in f.get("tcc_grants") or []:
        w, cap = TCC_SERVICES.get(g["service"], (30, g["service"]))
        prizes.append({"weight": w, "cap": "TCC " + cap, "source": "tcc-db(%s)" % g.get("db", ""),
                       "key": g["service"]})
    if f.get("sip_inherited_from"):
        prizes.append({"weight": 85, "cap": "SIP bypass (inherited from %s)"
                       % os.path.basename(f["sip_inherited_from"].get("root", "")), "source": "sip-graph",
                       "key": "sip_inherited"})
    launchable = [p for p in prizes]  # prizes you get when YOU launch it (env injection)
    if f.get("run_as_root"):
        prizes.append({"weight": 80, "cap": "root", "source": f.get("root_reason", "runs as root"), "key": "root"})
    if f.get("suid") and f.get("uid") == 0:
        p = {"weight": 85, "cap": "root (setuid)", "source": "setuid", "key": "suid"}
        prizes.append(p)
        launchable.append(p)

    def score(ps):
        if not ps:
            return 0
        ws = sorted((p["weight"] for p in ps), reverse=True)
        return min(100, ws[0] + sum(3 for _ in ws[1:4]))

    f["lib_validation_off"] = bool(lv_off_reasons)
    f["lib_validation_off_reasons"] = lv_off_reasons
    f["dyld_env_allowed"] = bool(dyld_reasons)
    f["dyld_env_reasons"] = dyld_reasons
    f["get_task_allow"] = gta
    f["prizes"] = sorted(prizes, key=lambda p: -p["weight"])
    f["prize_score"] = score(prizes)
    f["launch_prize_score"] = score(launchable)
    f["tcc_prize_score"] = score([p for p in prizes if p["source"].startswith("tcc")])
    f["ent_prize_score"] = score([p for p in prizes if p["source"] == "entitlement"])
    f["has_launch_constraints"] = bool(f.get("launch_constraints"))
    return f


def _prize_summary(f, n=4) -> str:
    caps = []
    for p in f.get("prizes", []):
        if p["cap"] not in caps:
            caps.append(p["cap"])
    return ", ".join(caps[:n]) or "nothing obvious"


# Capabilities an unprivileged attacker effectively already has against a binary they run as
# themselves: being able to debug/JIT a process in your own session is not an escalation. They only
# become a prize when the binary runs with privilege (root/suid/daemon), which adds its own prize.
_SELF_ONLY_CAPS = {"debugger", "debugger (private)", "jit", "allow-unsigned"}
_NO_GAIN = (" It runs as the current user and holds nothing beyond code execution you already have, so this is "
            "not an escalation unless a more privileged process runs it.")


_TCC_REQUEST_ENTS = ("com.apple.security.device.camera", "com.apple.security.device.audio-input",
                     "com.apple.security.device.microphone", "com.apple.security.personal-information.")


def _unknown_tcc_grants(f) -> bool:
    """The program asks for camera, microphone or personal data and the user's TCC database was not read."""
    ents = f.get("entitlements") or {}
    unread = set(f.get("tcc_unread") or ()) - {"system"}  # these grants live in the user's database
    return bool(unread) and any(k.startswith(_TCC_REQUEST_ENTS) and entitlement_truthy(ents, k) for k in ents)


def _escalation_score(f, source: str = "") -> int:
    """Prize score counting only capabilities that cross a privilege boundary.

    ``source`` keeps only the prizes that come from there ("entitlement": what a copy of the
    binary still has).

    Injecting into a binary gains you whatever that binary can do. If its only 'prize' is that it is
    debuggable/JIT-capable and it runs as you, injecting yields code execution you already have, so
    it is not an escalation. ``run_as_root``/``suid`` add a real prize, so privileged targets keep a
    high score."""
    ps = [p for p in (f.get("prizes") or []) if p.get("cap") not in _SELF_ONLY_CAPS
          and (not source or p.get("source") == source)]
    if not ps:
        return 0
    ws = sorted((p["weight"] for p in ps), reverse=True)
    return min(100, ws[0] + sum(3 for _ in ws[1:4]))


def _bounty(f, kind="logic") -> str:
    return BOUNTY[kind] if f.get("is_apple") else BOUNTY["third_party"]


def _tcc_or_logic(f) -> str:
    return "tcc" if f.get("tcc_prize_score", 0) >= f.get("ent_prize_score", 0) and f.get("tcc_prize_score") else "logic"


# --------------------------------------------------------------------------
# Injection rules
# --------------------------------------------------------------------------
@rule("INJ-DYLD-INSERT", "DYLD_INSERT_LIBRARIES honored and library validation off on a valuable binary")
def r_dyld_insert(f):
    if f["dyld_env_allowed"] and f["lib_validation_off"] and f["launch_prize_score"] >= 30:
        # severity follows what you actually gain: a debuggable user binary with no privileged
        # launcher yields code execution you already have, so it is not critical. run_as_root/suid
        # add a real prize that keeps the escalation score (and severity) high.
        esc = _escalation_score(f)
        dead_end = esc == 0 and not (f.get("run_as_root") or f.get("suid"))
        note = _NO_GAIN if dead_end else ""
        yield Finding(
            "INJ-DYLD-INSERT", "DYLD_INSERT_LIBRARIES injection -> " + _prize_summary(f),
            _sev_from_prize(esc), "injection",
            "dyld will load an attacker dylib through DYLD_INSERT_LIBRARIES and library validation will not "
            "reject it. Code runs with this binary's entitlements/TCC grants (%s).%s" % (_prize_summary(f), note),
            {"dyld_env": f["dyld_env_reasons"], "library_validation": f["lib_validation_off_reasons"],
             "prizes": f["prizes"][:6]},
            "cc -dynamiclib -o /tmp/mhe.dylib poc.c  (constructor that logs getpid()/writes a marker)\n"
            "DYLD_INSERT_LIBRARIES=/tmp/mhe.dylib '%s'\n"
            "Then confirm the TCC/entitlement is usable from the injected code." % f["path"],
            _bounty(f, _tcc_or_logic(f)), [REFERENCES["dyld"], REFERENCES["tcc"]])


@rule("INJ-DYLIB-HIJACK", "Linked dylib can be planted/replaced by the user and LV is off")
def r_dylib_hijack(f):
    hij = [d for d in f.get("dylibs") or [] if d.get("hijackable")]
    if not hij:
        return
    note = " The binary runs as root, so a planted dylib gives root." if f.get("run_as_root") else ""
    if f["lib_validation_off"]:
        esc = _escalation_score(f)
        if f.get("run_as_root") or f.get("suid"):
            sev = "critical"
        else:
            sev = _sev_from_prize(esc)
            note = "" if esc else _NO_GAIN
            if not esc and _unknown_tcc_grants(f):
                sev, note = "medium", (" It asks for camera, microphone or personal data and the TCC database could "
                                       "not be read: if the user granted that, the planted dylib gets it too.")
        lv = "library validation is off (%s)" % ", ".join(f["lib_validation_off_reasons"])
    else:
        # LV on: a planted unsigned dylib is rejected. Still worth noting for DoS / team-signed tricks.
        sev, lv = "low", "library validation ON: a planted dylib must be signed by the same team/Apple"
    yield Finding(
        "INJ-DYLIB-HIJACK", "Dylib hijack (%d hijackable) -> %s" % (len(hij), _prize_summary(f)), sev, "injection",
        "A dylib this binary loads lives in (or is searched first in) a location the user can write; %s.%s"
        % (lv, note),
        {"dylibs": hij[:10], "library_validation": f["lib_validation_off_reasons"]},
        "Build a dylib exporting the same symbols (or re-export the original with -reexport_library), "
        "drop it at: %s, then start '%s' (or wait for launchd)." % (hij[0]["resolved"], f["path"]),
        _bounty(f, "logic"), [REFERENCES["dylib_hijack"]])


@rule("INJ-RELOCATE-HIJACK", "Relative imports + LV off + no launch constraints: copy binary and plant dylib")
def r_relocation(f):
    if not f["lib_validation_off"] or f.get("has_launch_constraints"):
        return
    rel = [d for d in f.get("dylibs") or [] if d.get("relative") and d.get("status") != "shared_cache"]
    esc = _escalation_score(f, "entitlement")  # a copy keeps the entitlements, not the TCC grants or root
    if not rel or esc < 40 or f.get("suid"):
        return
    yield Finding(
        "INJ-RELOCATE-HIJACK", "Copy & hijack relative dylib -> " + _prize_summary(f),
        _sev_from_prize(esc), "injection",
        "The binary loads dylibs relative to its own location (@executable_path/@loader_path/@rpath), has no "
        "launch constraints and no library validation. Entitlements travel with the code signature, so a copy "
        "placed in a user-writable directory next to a malicious dylib keeps its entitlements.",
        {"relative_dylibs": [d["raw"] for d in rel[:10]], "rpaths": f.get("rpaths")},
        "mkdir -p /tmp/reloc && cp -R <bundle or binary> /tmp/reloc/ ; plant %s relative to the copy; run it."
        % rel[0]["raw"],
        _bounty(f, _tcc_or_logic(f)), [REFERENCES["dylib_hijack"], REFERENCES["launch_constraints"]])


@rule("INJ-DLOPEN", "dlopen/NSBundle loading with LV off on a valuable binary")
def r_dlopen(f):
    if (f["lib_validation_off"] and "dlopen" in (f.get("imports") or {}) and _escalation_score(f) >= 50
            and not any(d.get("hijackable") for d in f.get("dylibs") or [])):
        yield Finding(
            "INJ-DLOPEN", "Runtime dlopen with LV off -> " + _prize_summary(f), "medium", "injection",
            "The binary loads code at runtime (dlopen/NSBundle) and does not enforce library validation. "
            "If any dlopen path is relative, user-controlled (env, prefs, plugin dir) or missing, it is injectable.",
            {"imports": f["imports"]["dlopen"]},
            "Run it under `sudo fs_usage -w -f filesys <pid>` or an ES client and look for failed opens of "
            "*.dylib/*.bundle/*.plugin in writable paths; check plugin directories and defaults keys.",
            _bounty(f, "logic"), [REFERENCES["dylib_hijack"]])


@rule("INJ-TASK-PORT", "get-task-allow on a valuable binary")
def r_task_port(f):
    if f["get_task_allow"] and f["prize_score"] >= 30:
        # platform binaries: XNU hands non-platform callers only a restricted task port (verified on
        # macOS 26/27). Otherwise severity follows the escalation value: taking the task port of a
        # debuggable user binary that runs as you is not a privilege gain.
        esc = _escalation_score(f)
        sev = "low" if (f.get("platform_binary") or (esc == 0 and not (f.get("run_as_root") or f.get("suid")))) \
            else _sev_from_prize(esc)
        yield Finding(
            "INJ-TASK-PORT", "get-task-allow -> task port injection -> " + _prize_summary(f)
            + (" (platform binary: likely restricted port)" if f.get("platform_binary") else ""),
            sev, "injection",
            "Signed with get-task-allow: its task port can be taken (root, or the user with Developer Tools "
            "access) to write memory / create threads and act with its entitlements. On platform binaries XNU "
            "may only hand non-platform callers a restricted port: run `machawkeye verify <id> --probe`.",
            {"cs_flags": f.get("cs_flag_names")},
            "lldb -p <pid> (or task_for_pid + thread_create_running) and call into the entitled APIs.",
            _bounty(f, _tcc_or_logic(f)), [REFERENCES["dyld"]])


@rule("INJ-ELECTRON", "Electron app with exploitable fuses")
def r_electron(f):
    b = f.get("bundle_info") or {}
    if not b.get("is_electron") or not f.get("is_bundle_main"):
        return
    fuses = b.get("electron_fuses") or {}
    vectors = []
    if fuses.get("RunAsNode") == "enabled":
        vectors.append("ELECTRON_RUN_AS_NODE=1 '%s' -e '<js>'" % f["path"])
    if fuses.get("EnableNodeOptionsEnvironmentVariable") == "enabled":
        vectors.append("NODE_OPTIONS='--require /tmp/payload.js' '%s'" % f["path"])
    if fuses.get("EnableNodeCliInspectArguments") == "enabled":
        vectors.append("'%s' --inspect=9229  (then attach a debugger)" % f["path"])
    if fuses.get("EnableEmbeddedAsarIntegrityValidation") in ("disabled", None) and b.get("electron_asar"):
        vectors.append("modify Contents/Resources/app.asar (needs write to the bundle: copy the app or "
                       "kTCCServiceSystemPolicyAppBundles)")
    if not fuses:
        vectors.append("fuse wire not found (old Electron: ELECTRON_RUN_AS_NODE / --inspect likely work)")
    if not vectors:
        return
    sev = _sev_from_prize(_escalation_score(f), "medium")  # apps like these collect TCC grants later on
    yield Finding(
        "INJ-ELECTRON", "Electron code injection -> " + _prize_summary(f), sev, "injection",
        "Electron app whose fuses allow running attacker JavaScript inside the app process, inheriting its "
        "TCC permissions and entitlements.",
        {"fuses": fuses, "vectors": vectors, "usage_descriptions": list((b.get("usage_descriptions") or {}).keys())},
        "\n".join(vectors), _bounty(f, "tcc"), [REFERENCES["electron"]])


# --------------------------------------------------------------------------
# XPC / IPC attack surface
# --------------------------------------------------------------------------
def _dangerous_selectors(f) -> List[str]:
    out = []
    for s in f.get("xpc_selectors") or []:
        low = s.lower()
        if any(w.lower() in low for w in DANGEROUS_SELECTOR_WORDS):
            out.append(s)
    return out


def client_check_signs(f) -> List[str]:
    """Signs that a server limits its clients in a way the plain API names do not show. They say that a check
    exists, not that every method goes through it."""
    imports, out = f.get("imports") or {}, []
    if f.get("entitlement_checks"):
        out.append("code named after a client check (%s)" % ", ".join(f["entitlement_checks"][:3]))
    if {"_AuthorizationCreateFromExternalForm", "_AuthorizationCopyRights"} <= set(imports.get("authorization") or []):
        out.append("an authorization right the client must hold")
    if "self_sandbox" in imports:
        out.append("a sandbox it enters itself (%s)" % imports["self_sandbox"][0].lstrip("_"))
    if "client_user" in imports and "own_user" in imports:
        out.append("a comparison of the client's user with its own")
    return out


PATH_METHOD_RE = re.compile(r"[Pp]ath|URL|[Dd]irectory")


def _apple_server_severity(f, signs: List[str]) -> str:
    """Reading Apple's servers showed that the PID is almost always only logged. A lead stays at medium when nothing
    limits the clients and a method takes a location, or when the methods are not visible (plain C)."""
    selectors = f.get("xpc_selectors") or []
    if signs or (selectors and not any(PATH_METHOD_RE.search(s) for s in selectors)):
        return "low"
    if f.get("run_as_root") and f.get("location_keys") and "message_string" in (f.get("imports") or {}):
        return "medium"  # a root server that may read a path out of a plain C message
    pid_only = "xpc_pid_check" in (f.get("imports") or {}) or "processIdentifier" in (f.get("objc_markers") or [])
    return "medium" if selectors or not pid_only else "low"


@rule("XPC-CLIENT-CHECK", "Privileged XPC server with missing / PID-based client validation")
def r_xpc(f):
    imports = f.get("imports") or {}
    markers = set(f.get("objc_markers") or [])
    is_server = "xpc_server" in imports or "listener:shouldAcceptNewConnection:" in markers \
        or "initWithMachServiceName:" in markers
    if not is_server or not (f.get("run_as_root") or f["prize_score"] >= 60):
        return
    if not f.get("mach_services") and not f.get("is_helper_tool"):
        return
    # entitlement checks on the connection are audit-token based internally: count them as strong
    strong = "xpc_audit_token" in imports or "setCodeSigningRequirement:" in markers \
        or "setConnectionCodeSigningRequirement:" in markers or "auditToken" in markers \
        or "valueForEntitlement:" in markers
    pid_based = "xpc_pid_check" in imports or "processIdentifier" in markers
    danger = _dangerous_selectors(f)
    ev = {"mach_services": f.get("mach_services"), "objc_markers": sorted(markers),
          "imports": {k: imports[k] for k in ("xpc_server", "xpc_pid_check", "xpc_audit_token", "shell",
                                              "authorization") if k in imports},
          "dangerous_selectors": danger[:30], "all_selectors": (f.get("xpc_selectors") or [])[:60],
          "authorized_clients": (f.get("embedded_info_plist") or {}).get("SMAuthorizedClients")}
    base = 2 if f.get("run_as_root") else 1
    signs = client_check_signs(f)
    ev["check_signs"] = signs
    seen = " It does show %s: find out which methods that protects." % "; ".join(signs) if signs else ""
    if not strong and pid_based:
        sev = ("critical" if base == 2 else "high") if not f.get("is_apple") else _apple_server_severity(f, signs)
        yield Finding(
            "XPC-CLIENT-CHECK", "XPC client validated by PID only (PID reuse) -> " + _prize_summary(f), sev, "ipc",
            "The XPC server references processIdentifier/xpc_connection_get_pid but no audit-token / code "
            "requirement API. PID-based checks are bypassable with posix_spawn PID reuse races. The PID may also be "
            "read only to log it." + seen,
            ev, "Enumerate the protocol (class-dump / ipsw class-dump), connect with NSXPCConnection to %s, "
            "and race exec of an allowed client binary after sending the message." %
            ", ".join(f.get("mach_services") or ["<service>"]),
            _bounty(f, "logic"), [REFERENCES["xpc"], REFERENCES["pid_reuse"]])
    elif not strong:
        sev = _apple_server_severity(f, signs) if f.get("is_apple") else \
            ("critical" if danger else "high") if base == 2 else "medium"
        yield Finding(
            "XPC-CLIENT-CHECK", "XPC server without visible client validation -> " + _prize_summary(f), sev, "ipc",
            "No audit-token, code-signing-requirement or entitlement check API is referenced. Any local "
            "process may be able to call its methods%s.%s"
            % (" (dangerous-looking selectors present)" if danger else "", seen),
            ev, "Dump the exported protocol and call the methods from an unsigned client; check "
            "shouldAcceptNewConnection: in a disassembler (it may validate via a helper library).",
            _bounty(f, "logic"), [REFERENCES["xpc"]])
    elif danger and base == 2 and not f.get("is_apple"):
        yield Finding(
            "XPC-PRIV-METHODS", "Root XPC helper exposing dangerous methods (validate the checks)", "low", "ipc",
            "Client validation APIs are referenced, but the exported methods look powerful. Verify the "
            "requirement string (team id + identifier + hardened runtime / version pin) and look for "
            "path/command injection in arguments.", ev,
            "Read the code requirement passed to setCodeSigningRequirement:; if it does not pin the "
            "hardened runtime or a minimum version, an old vulnerable signed client can be injected and used.",
            _bounty(f, "logic"), [REFERENCES["xpc"]])


def checks_client_entitlement(f) -> bool:
    """True if the code can ask for an entitlement of the client that connects to it."""
    imports = f.get("imports") or {}
    task = imports.get("sec_task") or []  # SecTaskCopyValue... alone may read the program's own entitlements
    return bool("client_entitlement" in imports or "valueForEntitlement:" in (f.get("objc_markers") or [])
                or ("_SecTaskCreateWithAuditToken" in task and len(task) > 1))


@rule("IPC-TCC-DEPUTY", "TCC-entitled binary exposing IPC / URL / document surface")
def r_tcc_deputy(f):
    if f["tcc_prize_score"] < 50:
        return
    b = f.get("bundle_info") or {}
    surface = {}
    if f.get("mach_services"):
        surface["mach_services"] = f["mach_services"]
    if b.get("url_schemes") and f.get("is_bundle_main"):
        surface["url_schemes"] = b["url_schemes"]
    if b.get("apple_script_enabled") and f.get("is_bundle_main"):
        surface["apple_script"] = True
    if b.get("document_types") and f.get("is_bundle_main"):
        surface["document_types"] = b["document_types"][:20]
    if not surface:
        return
    guarded = set(surface) == {"mach_services"} and checks_client_entitlement(f)
    yield Finding(
        "IPC-TCC-DEPUTY", "TCC confused-deputy surface -> " + _prize_summary(f), "low" if guarded else "medium", "ipc",
        "Holds valuable TCC access and accepts input from other processes. Look for actions that read/write "
        "files, take screenshots, or run scripts on behalf of the caller."
        + (" Rated low because its only input is mach services and the code can check an entitlement of the client, "
           "which normal programs do not have. Confirm that every service does it." if guarded else ""),
        {"surface": surface, "client_entitlement_check": checks_client_entitlement(f), "prizes": [p for p in f["prizes"] if p["source"].startswith("tcc")][:8]},
        "Fuzz the URL handlers (open 'scheme://...'), Apple Events dictionary (sdef), and XPC methods for "
        "file paths controlled by the caller.", _bounty(f, "tcc"), [REFERENCES["tcc"]])


@rule("AUTH-WEAK-RULE", "Authorization rule for this bundle is weak")
def r_auth(f):
    weak = [r for r in f.get("auth_rules") or [] if r.get("class") == "allow"
            or r.get("group") in ("everyone", "staff")]
    if weak:
        yield Finding(
            "AUTH-WEAK-RULE", "Weak authorization right(s) used by a privileged component", "high", "ipc",
            "authorizationdb rules prefixed with the bundle id are granted to everyone / without credentials. "
            "If the helper gates privileged XPC methods with these rights, any user can call them.",
            {"rules": weak}, "security authorizationdb read <right>; then call the helper method that checks it.",
            _bounty(f, "logic"), [REFERENCES["xpc"]])


# --------------------------------------------------------------------------
# Filesystem / launchd LPE
# --------------------------------------------------------------------------
@rule("FS-LAUNCHD-WRITABLE", "launchd job plist / program / arguments writable by the user")
def r_launchd(f):
    for j in f.get("launchd_jobs") or []:
        issues = []
        if j.get("plist_writable"):
            issues.append("plist writable (%s)" % j.get("plist_writable_reason"))
        if j.get("program_writable"):
            issues.append("program writable (%s)" % j.get("program_writable_reason"))
        if j.get("program_missing_creatable"):
            issues.append("program missing and creatable (%s)" % j.get("program_missing_reason"))
        for a in j.get("writable_args") or []:
            issues.append("argument file writable: %s (%s)" % (a["path"], a["why"]))
        if not issues:
            continue
        daemon = "daemon" in j.get("domain", "")
        if daemon or j.get("user") == "root":
            sev, gain = "critical", "root"
        elif j.get("domain") in ("agent", "system-agent", "bundle-agent"):
            sev, gain = "medium", "code execution in every user's session"
        else:
            sev, gain = "low", "persistence"
        yield Finding(
            "FS-LAUNCHD-WRITABLE", "Writable launchd job %s -> %s" % (j["label"], gain), sev, "filesystem",
            "; ".join(issues), {"job": {k: j.get(k) for k in ("label", "plist_path", "domain", "user", "program",
                                                               "program_args", "run_at_load", "keep_alive")}},
            "Replace the writable component with a payload and trigger the job (reboot/login or "
            "`launchctl kickstart`).", BOUNTY["logic"] if f.get("is_apple") else BOUNTY["third_party"], [])


@rule("FS-WRITABLE-PRIV-BINARY", "A privileged binary can be modified/replaced by the user")
def r_writable_binary(f):
    if not f.get("writable"):
        return
    suid_root = bool(f.get("suid") or f.get("run_as_root"))
    if suid_root or f["prize_score"] >= 50:
        tcc_path = [g for g in f.get("tcc_grants") or [] if g.get("client_type") == 1]
        note = ""
        if suid_root:
            sev = "critical"  # replacing a root/setuid binary runs your code as root
        else:
            # A non-privileged app only escalates if its capability survives the swap. A TCC grant
            # pinned to the code requirement (signed + hardened runtime, no path-based entry) is
            # reset by macOS the moment the binary changes, and hardened runtime + library
            # validation block injecting a payload into the launch -- so without a path-based grant
            # or an injection vector, replacing the binary is a dead end, not a TCC bypass.
            injectable = bool(f.get("lib_validation_off") or f.get("get_task_allow")
                              or f.get("dyld_env_allowed") or not f.get("signed") or f.get("adhoc"))
            if tcc_path:
                sev, note = "high", " Path-based TCC grant found: it survives a binary swap."
            elif not _escalation_score(f):
                sev, note = "low", _NO_GAIN
            elif injectable:
                sev, note = "high", (" No hardened runtime / library validation: a payload can be "
                                     "injected at the next launch.")
            else:
                sev, note = "low", (" TCC grants here are pinned to the code requirement (csreq): "
                                    "replacing the binary resets them, and hardened runtime + library "
                                    "validation block injection, so this is not a usable TCC bypass.")
        yield Finding(
            "FS-WRITABLE-PRIV-BINARY", "Writable privileged binary -> " + _prize_summary(f), sev, "filesystem",
            "The file (or its directory) is writable by the current user: %s.%s" % (f.get("writable_reason"), note),
            {"owner": f.get("owner"), "mode": f.get("mode"), "tcc_path_grants": tcc_path},
            "Back it up, replace it with a wrapper that runs your payload then execs the original.",
            BOUNTY["third_party"] if not f.get("is_apple") else BOUNTY["logic"], [])


def sip_power(f) -> str:
    """How this process can write SIP-protected locations: '', 'own', 'heritable' or 'inherited'."""
    ents = f.get("entitlements") or {}
    if entitlement_truthy(ents, "com.apple.rootless.install.heritable"):
        return "heritable"
    if f.get("sip_inherited_from"):
        return "inherited"
    if entitlement_truthy(ents, "com.apple.rootless.install"):
        return "own"
    return ""


FOLLOWING_META_OPS = {"_chflags", "_setattrlist", "_removexattr", "_setxattr", "_chmod", "_chown",
                      "_acl_set_file", "_copyfile", "_rename", "_renamex_np", "_clonefile", "_removefile"}


@rule("SIP-FLAG-OPS", "SIP-capable process changes file flags / xattrs / ownership (Floro pattern)")
def r_sip_flag_ops(f):
    power = sip_power(f)
    if not power:
        return
    imp = f.get("imports") or {}
    flags, xattrs = imp.get("flag_ops") or [], imp.get("xattr_ops") or []
    rootless_str = [x for x in f.get("interesting_strings") or [] if x.startswith("com.apple.rootless")]
    if not (flags or xattrs or (rootless_str and (imp.get("perm_ops") or imp.get("path_move")))):
        return
    ops = sorted(set(flags + xattrs + (imp.get("perm_ops") or []) + (imp.get("path_move") or [])))
    following = sorted(set(ops) & FOLLOWING_META_OPS)
    if following and (flags or rootless_str):
        sev = "high"
    elif following:
        sev = "medium"
    else:
        sev = "low"
    src = f.get("sip_inherited_from") or {}
    via = (" (inherits SIP from %s)" % src.get("root")) if src else ""
    yield Finding(
        "SIP-FLAG-OPS", "SIP-%s process changes file flags/xattrs/ownership%s" % (power, via), sev, "sip",
        "A process that can write SIP-protected locations calls %s. If any target path is derived from something "
        "the attacker controls (a name in /Applications, /tmp, /Users/Shared, an argument, a plist) and the call "
        "follows symlinks, a planted symlink redirects it onto a protected path, e.g. clearing the `restricted` "
        "flag or the com.apple.rootless xattr (the Floro bug: system_installd removing `restricted` through a "
        "symlinked 'Install macOS ….app')." % ", ".join(ops[:8]),
        {"sip_power": power, "inherited_from": src, "flag_ops": flags, "xattr_ops": xattrs,
         "symlink_following_calls": following, "rootless_strings": rootless_str[:5],
         "path_strings": [p for p in f.get("path_strings") or [] if p.startswith(("/Applications", "/tmp",
                                                                                  "/private/tmp", "/Users"))][:15]},
        "sudo machawkeye verify <id> --trace 120 --trigger-cmd '<trigger>' (records setflags/deleteextattr/"
        "setmode/setowner and flags attacker symlinks it followed); `machawkeye triggers <id>` finds triggers.",
        BOUNTY["logic"] if f.get("is_apple") else BOUNTY["third_party"], [REFERENCES["sip"]])


USE_TEXT = {"write": "a planted link can redirect the write", "limited": "reads it, or refuses symlinks only",
            "safe": "does not follow a planted file or link"}


def _describe_uses(uses: Dict[str, Any]) -> str:
    """One sentence per path whose use was read in the code, the most promising first."""
    out = []
    for path, u in sorted(uses.items(), key=lambda x: (list(USE_TEXT) + ["unknown"]).index(x[1]["verdict"])):
        if u["verdict"] in USE_TEXT:
            calls = sorted({c["call"] + (" after an internal-build or installer check" if c.get("gated") else "")
                            for c in u["uses"] if u["verdict"] != "write" or c["kind"] == "write"})
            out.append("%s: %s (%s)" % (path, ", ".join(calls[:3]), USE_TEXT[u["verdict"]]))
    return " Read in the code: %s." % "; ".join(out[:6]) if out else ""


@rule("FS-TMP-RACE", "Privileged binary uses predictable paths in world-writable directories")
def r_tmp(f):
    ents = f.get("entitlements") or {}
    heritable = bool(sip_power(f)) or entitlement_truthy(ents, "com.apple.rootless.install")
    root = f.get("run_as_root") or (f.get("suid") and f.get("uid") == 0)
    if not (root or heritable or f.get("prize_score", 0) >= 60):
        return
    paths = [s for s in f.get("interesting_strings") or [] if s.startswith(SHARED_ROOTS)]
    launchd_out = sorted({p for j in f.get("launchd_jobs") or [] if j.get("user") == "root"
                          for p in j.get("output_paths") or [] if p.startswith(SHARED_ROOTS)})
    if not paths and not launchd_out:
        return
    predictable = [p for p in paths if is_fixed_shared_path(p)]
    templates = [p for p in paths if "XXX" in p]
    unsafe_tmp = [s for s in (f.get("imports") or {}).get("tempfile", []) if s in ("_mktemp", "_tmpnam", "_tempnam")]
    who = "SIP-heritable" if heritable else ("root" if root else "entitled")
    if predictable and (heritable or root):
        sev = "high"
    elif predictable or unsafe_tmp or launchd_out:
        sev = "medium"
    else:
        sev = "low"
    uses = {p: u for p, u in (f.get("tmp_uses") or {}).items() if p in predictable}
    # what the code does with each path only lowers the severity when every path is fully understood
    verdicts = {uses[p]["verdict"] if p in uses else "unknown" for p in predictable}
    if verdicts and not launchd_out and not unsafe_tmp:
        if verdicts <= {"safe"}:
            sev = "low"
        elif verdicts <= {"safe", "limited"}:
            sev = "medium"
    yield Finding(
        "FS-TMP-RACE", "%s process uses %s paths in world-writable dirs (symlink / pre-create race)"
        % (who.capitalize() if who != "SIP-heritable" else who, "predictable" if predictable or launchd_out else "temp"),
        sev, "filesystem",
        "Fixed paths in /tmp, /var/tmp or /Users/Shared used by a %s process are symlink, pre-creation and TOCTOU "
        "primitives: a planted symlink or attacker-owned directory can redirect its writes%s."
        % (who, " into SIP-protected locations" if heritable else "")
        + (" launchd also sends the job's output to %s: launchd opens those files, not the program, so test "
           "separately whether it follows a symlink there." % ", ".join(launchd_out) if launchd_out else "")
        + _describe_uses(uses),
        {"predictable": predictable[:25], "uses": uses, "launchd_output": launchd_out, "templates": templates[:10], "unsafe_tempfile_api": unsafe_tmp},
        "sudo machawkeye verify <id> --trace 30 --trigger-cmd '<trigger>' --probe-tmp   "
        "(plants canary symlinks on the predictable paths and checks if they are followed; use a VM snapshot)",
        _bounty(f, "logic"), [REFERENCES["sip"]] if heritable else [])


@rule("SUID-NONAPPLE", "Third-party / unusual setuid binary")
def r_suid(f):
    if not (f.get("suid") and f.get("uid") == 0) or f.get("is_apple"):
        return
    extra = []
    if f.get("dyld_environment"):
        extra.append("LC_DYLD_ENVIRONMENT: %s" % f["dyld_environment"])
    if f.get("rpaths"):
        extra.append("rpaths: %s" % f["rpaths"])
    if "shell" in (f.get("imports") or {}):
        extra.append("calls system()/popen()")
    sev = "high" if extra else "medium"
    yield Finding(
        "SUID-NONAPPLE", "Non-Apple setuid-root binary", sev, "filesystem",
        "Setuid root binaries not shipped by Apple are prime LPE targets (env handling, file ops, shell calls). "
        + ("; ".join(extra) if extra else ""), {"owner": f.get("owner"), "mode": f.get("mode"), "notes": extra},
        "Review argument/env parsing, PATH usage and file operations; run with strace-like tracing (dtruss).",
        BOUNTY["third_party"], [])


# --------------------------------------------------------------------------
# SIP / sandbox / platform
# --------------------------------------------------------------------------
@rule("SIP-HERITABLE-SPAWN", "SIP heritable entitlement on a binary that spawns children")
def r_sip(f):
    ents = f.get("entitlements") or {}
    if not entitlement_truthy(ents, "com.apple.rootless.install.heritable"):
        return
    spawn = (f.get("imports") or {}).get("process_spawn")
    if spawn:
        yield Finding(
            "SIP-HERITABLE-SPAWN", "Children inherit SIP bypass (rootless.install.heritable + spawn)", "high", "sip",
            "Every child this binary spawns inherits the right to modify SIP-protected locations. Controlling "
            "what it executes (scripts, env vars like PERL5OPT/PYTHONINSPECT/zshenv, plugin paths) = SIP bypass.",
            {"spawn_imports": spawn, "strings": [s for s in f.get("interesting_strings") or []][:20]},
            "Trace children with `sudo eslogger exec` while triggering it; look for scripts/paths you control.",
            BOUNTY["logic"], [REFERENCES["sip"]])


@rule("SANDBOX-EXCEPTIONS", "Sandbox temporary exceptions / custom SBPL")
def r_sandbox(f):
    ents = f.get("entitlements") or {}
    ex = {k: v for k, v in ents.items() if k.startswith("com.apple.security.temporary-exception.")}
    if not ex:
        return
    sev = "medium" if ("com.apple.security.temporary-exception.sbpl" in ex
                       or "com.apple.security.temporary-exception.mach-lookup.global-name" in ex) else "low"
    yield Finding(
        "SANDBOX-EXCEPTIONS", "Sandbox exceptions (%d)" % len(ex), sev, "sandbox",
        "Sandboxed process with explicit holes. Mach-lookup exceptions are reachable services from inside the "
        "sandbox (sandbox escape attack surface); file exceptions may allow dropping files outside the container.",
        {"exceptions": ex}, "Enumerate the listed mach services and fuzz them from a sandboxed test app.",
        _bounty(f, "sandbox"), [REFERENCES["sandbox"]])


@rule("PLATFORM-NO-LAUNCH-CONSTRAINTS", "High-value Apple binary without launch constraints")
def r_lc(f):
    if not f.get("is_apple") or f.get("has_launch_constraints") or f["ent_prize_score"] < 80:
        return
    yield Finding(
        "PLATFORM-NO-LAUNCH-CONSTRAINTS", "Powerful Apple binary without launch constraints", "info", "platform",
        "Can be copied/launched outside its expected location and by any parent. Combine with env/argument/"
        "file-based input to abuse its entitlements.", {"prizes": f["prizes"][:6]},
        "Check the binary's options (strings / man page), config files and env vars it reads.",
        BOUNTY["logic"], [REFERENCES["launch_constraints"]])


@rule("INFO-PRIVILEGED-SHELL", "Privileged process that shells out and exposes IPC")
def r_shell(f):
    imports = f.get("imports") or {}
    if (f.get("run_as_root") or f["prize_score"] >= 70) and "shell" in imports and (
            f.get("mach_services") or "xpc_server" in imports):
        yield Finding(
            "INFO-PRIVILEGED-SHELL", "Privileged IPC server calling system()/popen()", "medium", "ipc",
            "Command injection candidate: privileged process reachable over IPC that builds shell commands.",
            {"imports": imports["shell"], "mach_services": f.get("mach_services")},
            "Find the call sites of system/popen in a disassembler and trace back to XPC message fields.",
            _bounty(f, "logic"), [])


@rule("INFO-DYLD-ENV-CMD", "LC_DYLD_ENVIRONMENT in a binary")
def r_dyld_env_cmd(f):
    if f.get("dyld_environment") and f["prize_score"] >= 30:
        yield Finding(
            "INFO-DYLD-ENV-CMD", "Binary embeds DYLD environment variables", "low", "injection",
            "LC_DYLD_ENVIRONMENT sets dyld variables (e.g. DYLD_FRAMEWORK_PATH). Relative/writable paths "
            "here turn into a hijack.", {"values": f["dyld_environment"]}, "", _bounty(f, "logic"), [])


@rule("INFO-UNSIGNED-ROOT", "Root launchd program unsigned or ad-hoc signed (non Apple)")
def r_unsigned(f):
    if f.get("run_as_root") and not f.get("is_apple") and (not f.get("signed") or f.get("adhoc")):
        yield Finding(
            "INFO-UNSIGNED-ROOT", "Root daemon with ad-hoc/no signature", "low", "platform",
            "Nothing ties this root program to a developer identity; if any path to it becomes writable it can be "
            "swapped without breaking signature checks.", {"signer": f.get("signer"), "adhoc": f.get("adhoc")},
            "", BOUNTY["third_party"], [])


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------
def evaluate_job(j: Dict[str, Any]) -> List[Finding]:
    """Findings for a launchd job whose program was not analysed (script, missing binary...)."""
    f = {"path": j["plist_path"], "launchd_jobs": [j],
         "is_apple": j["plist_path"].startswith("/System/") or "/System/Library/" in j["plist_path"]}
    return sorted(list(r_launchd(f)) + list(patterns.r_daemon_in_app(f)), key=lambda x: -x.score)


def evaluate(f: Dict[str, Any], disabled: Iterable[str] = ()) -> List[Finding]:
    derive(f)
    out: List[Finding] = []
    disabled = set(disabled)
    for rid, _desc, fn in RULES:
        if rid in disabled:
            continue
        try:
            out.extend(fn(f) or [])
        except Exception as exc:  # a buggy rule must not abort the scan
            f.setdefault("errors", []).append("rule %s: %s" % (rid, exc))
    out.sort(key=lambda x: -x.score)
    return out


def summarize(f: Dict[str, Any], findings: List[Finding]) -> None:
    """Set risk / legacy-compatible privilege & injectability levels on ``f``."""
    if findings:
        top = findings[0].score
        f["risk_score"] = min(100, top + 2 * (len(findings) - 1))
        f["risk_level"] = findings[0].severity
    else:
        f["risk_score"], f["risk_level"] = 0, "none"
    p = f.get("prize_score", 0)
    f["privileged"] = "High" if p >= 70 else "Medium" if p >= 35 else "Low"
    inj_rules = {"INJ-DYLD-INSERT", "INJ-DYLIB-HIJACK", "INJ-ELECTRON", "INJ-TASK-PORT", "INJ-RELOCATE-HIJACK"}
    if any(x.rule in inj_rules and x.severity in ("critical", "high", "medium") for x in findings):
        f["injectable"] = "High"
    elif f.get("lib_validation_off") or f.get("dyld_env_allowed") or f.get("get_task_allow"):
        f["injectable"] = "Medium"
    else:
        f["injectable"] = "Low"


GRAPH_RULES = [
    ("SIP-INHERITOR-WRITABLE", "Attacker-writable binary / script spawned by a SIP-heritable process (SIP graph)"),
    ("SIP-INHERITOR-INTERPRETER", "Interpreter spawned by a SIP-heritable process (SIP graph)"),
]


SCRIPT_RULES = [
    ("SCRIPT-ROOT-UNSAFE", "Script run by a root launchd job uses paths the attacker controls"),
    ("SANDBOX-MACH-REACH", "Service a sandboxed app can call, without a visible client check (`machawkeye reach`)"),
]


def rules_catalog() -> List[Dict[str, str]]:
    return [{"id": rid, "description": desc} for rid, desc, _ in RULES] + \
        [{"id": rid, "description": desc} for rid, desc in GRAPH_RULES + SCRIPT_RULES]


from . import patterns  # noqa: E402  (registers its rules; it needs everything above)
