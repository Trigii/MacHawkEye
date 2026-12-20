"""Library of hunting queries shared by the CLI, the shell and the web UI.

Includes the prebuilt queries from the legacy SwiftUI GUI (ported to the new
schema) plus new attack-path oriented ones.
"""
from typing import Dict, List

Q = List[Dict[str, str]]

QUERIES: Q = [
    # ---------------- Attack paths
    {"id": "top-findings", "category": "Attack paths", "title": "Critical & high findings",
     "description": "Best leads first: every critical/high finding with the binary it affects.",
     "sql": "SELECT severity, rule, title, path, bounty FROM findings WHERE severity IN ('critical','high') "
            "ORDER BY score DESC, rule"},
    {"id": "top-binaries", "category": "Attack paths", "title": "Riskiest binaries",
     "description": "Binaries ranked by combined risk (prize x door).",
     "sql": "SELECT risk_score, risk_level, path, privileged, injectable, findings_count, privileged_reasons "
            "FROM binaries WHERE risk_score > 0 ORDER BY risk_score DESC, prize_score DESC LIMIT 300"},
    {"id": "priv-injectable", "category": "Attack paths", "title": "High privileged AND injectable",
     "description": "Legacy MacHawkEye flagship query: high value binaries with an injection door.",
     "sql": "SELECT path, privileged_reasons, injectable_reasons FROM binaries "
            "WHERE privileged='High' AND injectable IN ('High','Medium') ORDER BY risk_score DESC"},
    {"id": "apple-leads", "category": "Attack paths", "title": "Apple-binary leads (Apple Security Bounty)",
     "description": "Findings on Apple-signed code: candidates for the Apple Security Bounty.",
     "sql": "SELECT f.severity, f.rule, f.title, f.path, f.bounty FROM findings f JOIN binaries b ON b.id=f.binary_id "
            "WHERE b.is_apple=1 AND f.severity IN ('critical','high','medium') ORDER BY f.score DESC"},
    {"id": "third-party-leads", "category": "Attack paths", "title": "Third-party leads (vendor programs)",
     "description": "Findings on non-Apple software: report to the vendor's own bug bounty.",
     "sql": "SELECT f.severity, f.rule, f.title, f.path, b.signer FROM findings f LEFT JOIN binaries b ON b.id=f.binary_id "
            "WHERE COALESCE(b.is_apple,0)=0 AND f.severity IN ('critical','high','medium') ORDER BY f.score DESC"},
    # ---------------- Injection
    {"id": "dyld-insert", "category": "Injection", "title": "DYLD_INSERT_LIBRARIES + no library validation",
     "description": "Env var injection works and any dylib is accepted.",
     "sql": "SELECT path, privileged, privileged_reasons FROM binaries WHERE lib_validation_off=1 AND "
            "dyld_env_allowed=1 AND privileged!='Low' ORDER BY prize_score DESC"},
    {"id": "hijackable-dylibs", "category": "Injection", "title": "Hijackable dylibs on binaries without LV",
     "description": "Missing / writable / rpath-shadowable dylibs of binaries that do not enforce library validation.",
     "sql": "SELECT b.path, b.privileged, d.raw, d.resolved, d.status, d.reason FROM dylibs d "
            "JOIN binaries b ON b.id=d.binary_id WHERE d.hijackable=1 AND b.lib_validation_off=1 "
            "ORDER BY b.prize_score DESC"},
    {"id": "missing-weak", "category": "Injection", "title": "Missing weak / rpath dylibs (any binary)",
     "description": "Dylibs that do not exist on disk (dlopen/dyld hijack candidates, potentially root needed).",
     "sql": "SELECT b.path, d.raw, d.kind, d.resolved, d.status FROM dylibs d JOIN binaries b ON b.id=d.binary_id "
            "WHERE d.status IN ('missing','creatable') ORDER BY b.prize_score DESC"},
    {"id": "relative-imports", "category": "Injection", "title": "Privileged, no LV, relative imports",
     "description": "Legacy query: copy the app to a writable folder and hijack the relative library.",
     "sql": "SELECT b.path, b.privileged_reasons, d.raw FROM binaries b JOIN dylibs d ON d.binary_id=b.id "
            "WHERE b.lib_validation_off=1 AND b.privileged IN ('High','Medium') AND d.relative=1 "
            "AND b.has_launch_constraints=0 ORDER BY b.prize_score DESC"},
    {"id": "electron", "category": "Injection", "title": "Electron apps and their fuses",
     "description": "RunAsNode / NODE_OPTIONS / --inspect enabled means JS injection inheriting the app's TCC.",
     "sql": "SELECT path, bundle_id, version, json_extract(electron_fuses,'$.RunAsNode') AS RunAsNode, "
            "json_extract(electron_fuses,'$.EnableNodeOptionsEnvironmentVariable') AS NodeOptions, "
            "json_extract(electron_fuses,'$.EnableNodeCliInspectArguments') AS Inspect, "
            "json_extract(electron_fuses,'$.EnableEmbeddedAsarIntegrityValidation') AS AsarIntegrity "
            "FROM bundles WHERE is_electron=1"},
    {"id": "get-task-allow", "category": "Injection", "title": "get-task-allow binaries",
     "description": "Task port obtainable by same-user processes.",
     "sql": "SELECT path, privileged, privileged_reasons FROM binaries WHERE get_task_allow=1 ORDER BY prize_score DESC"},
    {"id": "apple-no-lv", "category": "Injection", "title": "Apple binaries with library validation disabled",
     "description": "Apple code that loads third-party libraries (plugins): classic TCC bypass hunting ground.",
     "sql": "SELECT b.path, b.privileged_reasons FROM binaries b JOIN entitlements e ON e.binary_id=b.id "
            "WHERE b.is_apple=1 AND e.key IN ('com.apple.security.cs.disable-library-validation',"
            "'com.apple.private.security.clear-library-validation') ORDER BY b.prize_score DESC"},
    # ---------------- IPC
    {"id": "root-mach-services", "category": "IPC / XPC", "title": "Mach services of root daemons",
     "description": "Every mach service exposed by a root launchd job (XPC attack surface).",
     "sql": "SELECT m.name, m.domain, j.program, b.is_apple, b.hardened_runtime FROM mach_services m "
            "JOIN launchd_jobs j ON j.id=m.job_id LEFT JOIN binaries b ON b.id=m.binary_id "
            "WHERE m.user='root' ORDER BY b.is_apple, m.name"},
    {"id": "helpers", "category": "IPC / XPC", "title": "Privileged helper tools",
     "description": "SMJobBless / SMAppService helpers: historically the #1 macOS LPE source.",
     "sql": "SELECT path, signer, mach_services, risk_level, findings_count FROM binaries WHERE is_helper_tool=1 "
            "ORDER BY risk_score DESC"},
    {"id": "xpc-findings", "category": "IPC / XPC", "title": "XPC client-validation findings",
     "description": "PID-based or missing peer validation in privileged XPC servers.",
     "sql": "SELECT severity, title, path FROM findings WHERE rule LIKE 'XPC-%' ORDER BY score DESC"},
    {"id": "xpc-pid", "category": "IPC / XPC", "title": "Binaries using xpc_connection_get_pid",
     "description": "PID based checks are racy (PID reuse).",
     "sql": "SELECT b.path, b.run_as_root, b.mach_services FROM imports i JOIN binaries b ON b.id=i.binary_id "
            "WHERE i.symbol='_xpc_connection_get_pid' ORDER BY b.run_as_root DESC"},
    {"id": "url-schemes", "category": "IPC / XPC", "title": "URL scheme handlers",
     "description": "1-click / remote attack surface.",
     "sql": "SELECT path, bundle_id, url_schemes FROM bundles WHERE url_schemes != '' ORDER BY path"},
    {"id": "auth-rules", "category": "IPC / XPC", "title": "Weak authorization rights",
     "description": "authorizationdb rights granted to everyone / allow.",
     "sql": "SELECT name, class, grp, comment FROM auth_rules WHERE class='allow' OR grp IN ('everyone','staff')"},
    # ---------------- Filesystem
    {"id": "launchd-writable", "category": "Filesystem", "title": "Writable launchd components",
     "description": "Writable plist / program / arguments of launchd jobs (direct LPE when daemon).",
     "sql": "SELECT domain, label, user, program, plist_writable, program_writable, program_missing_creatable, "
            "writable_args FROM launchd_jobs WHERE plist_writable=1 OR program_writable=1 OR "
            "program_missing_creatable=1 OR writable_args != '[]'"},
    {"id": "writable-binaries", "category": "Filesystem", "title": "User-writable binaries",
     "description": "Binaries the current user can modify or replace.",
     "sql": "SELECT path, owner, mode, writable_reason, privileged FROM binaries WHERE writable=1 ORDER BY prize_score DESC"},
    {"id": "suid", "category": "Filesystem", "title": "SUID / SGID binaries",
     "description": "setuid/setgid binaries (non-Apple first).",
     "sql": "SELECT path, owner, mode, is_apple, signer FROM binaries WHERE suid=1 OR sgid=1 ORDER BY is_apple, path"},
    {"id": "writable-scripts", "category": "Filesystem", "title": "Writable executable scripts",
     "description": "Scripts with a shebang that the user can modify.",
     "sql": "SELECT path, interpreter, owner, mode, writable_reason FROM scripts WHERE writable=1"},
    {"id": "acls-xattrs", "category": "Filesystem", "title": "Binaries with ACLs",
     "description": "Legacy query: executables with ACLs.",
     "sql": "SELECT path, acl FROM binaries WHERE acl != ''"},
    # ---------------- Entitlements / TCC
    {"id": "ent-inventory", "category": "Entitlements & TCC", "title": "Entitlement inventory",
     "description": "How many binaries hold each entitlement (rare + private = interesting).",
     "sql": "SELECT key, COUNT(*) AS n FROM entitlements GROUP BY key ORDER BY n ASC, key"},
    {"id": "tcc-allow", "category": "Entitlements & TCC", "title": "Pre-approved TCC (com.apple.private.tcc.allow)",
     "description": "Binaries that bypass TCC prompts for listed services.",
     "sql": "SELECT b.path, e.value, b.injectable FROM entitlements e JOIN binaries b ON b.id=e.binary_id "
            "WHERE e.key='com.apple.private.tcc.allow' ORDER BY b.injectable"},
    {"id": "tcc-db", "category": "Entitlements & TCC", "title": "TCC database grants",
     "description": "User-granted TCC permissions (path based grants are the juiciest).",
     "sql": "SELECT client, client_type, service, auth_value, db FROM tcc WHERE auth_value>=2 "
            "ORDER BY client_type DESC, service"},
    {"id": "sip-heritable", "category": "Entitlements & TCC", "title": "SIP bypass entitlements",
     "description": "com.apple.rootless.install(.heritable) holders.",
     "sql": "SELECT b.path, e.key, b.injectable FROM entitlements e JOIN binaries b ON b.id=e.binary_id "
            "WHERE e.key LIKE 'com.apple.rootless.install%'"},
    {"id": "task-ports", "category": "Entitlements & TCC", "title": "Task port entitlements",
     "description": "Legacy query: com.apple.system-task-ports / task_for_pid-allow.",
     "sql": "SELECT b.path, e.key FROM entitlements e JOIN binaries b ON b.id=e.binary_id "
            "WHERE e.key LIKE 'com.apple.system-task-ports%' OR e.key='task_for_pid-allow'"},
    {"id": "sandbox-exceptions", "category": "Entitlements & TCC", "title": "Sandbox temporary exceptions",
     "description": "Sandbox holes: mach-lookup / file / SBPL exceptions.",
     "sql": "SELECT b.path, e.key, e.value FROM entitlements e JOIN binaries b ON b.id=e.binary_id "
            "WHERE e.key LIKE 'com.apple.security.temporary-exception.%'"},
    {"id": "keychain-wildcard", "category": "Entitlements & TCC", "title": "Keychain access group wildcards",
     "description": "keychain-access-groups containing '*'.",
     "sql": "SELECT b.path, e.value FROM entitlements e JOIN binaries b ON b.id=e.binary_id "
            "WHERE e.key='keychain-access-groups' AND e.value LIKE '%\"*\"%'"},
    # ---------------- Inventory
    {"id": "running-root", "category": "Inventory", "title": "Processes running as root",
     "description": "Running root processes with their binary risk.",
     "sql": "SELECT p.pid, p.path, b.signer, b.risk_level FROM processes p LEFT JOIN binaries b ON b.id=p.binary_id "
            "WHERE p.user='root' ORDER BY b.risk_score DESC"},
    {"id": "non-apple-daemons", "category": "Inventory", "title": "Third-party launch daemons",
     "description": "Non-Apple root daemons (+ signer).",
     "sql": "SELECT j.label, j.program, b.signer, b.hardened_runtime, b.risk_level FROM launchd_jobs j "
            "LEFT JOIN binaries b ON b.id=j.binary_id WHERE j.domain IN ('daemon','bundle-daemon') ORDER BY j.label"},
    {"id": "unrestricted", "category": "Inventory", "title": "Unrestricted non-Apple executables",
     "description": "Legacy query: no hardened runtime / restrict.",
     "sql": "SELECT path, signer FROM binaries WHERE hardened_runtime=0 AND restrict_segment=0 AND is_apple=0"},
    {"id": "legacy-executables", "category": "Inventory", "title": "Legacy 'executables' view",
     "description": "Old MacHawkEye column names, so old saved queries keep working.",
     "sql": "SELECT * FROM executables LIMIT 500"},
]


def by_id(qid: str):
    for q in QUERIES:
        if q["id"] == qid:
            return q
    return None
