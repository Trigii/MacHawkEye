"""Offensive knowledge base: what an entitlement / TCC grant gives an attacker
that manages to run code inside the binary that holds it ("the prize").

``weight`` is the value of the prize (0-100) used for scoring. ``cap`` is a
short capability tag shown in the UI, so findings read like
"inject here -> get FDA" instead of a bare entitlement name.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

# (key, weight, capability, description). Keys ending in "*" are prefixes.
ENTITLEMENTS: List[Tuple[str, int, str, str]] = [
    # --- SIP / system integrity -------------------------------------------
    ("com.apple.rootless.install.heritable", 100, "SIP bypass (heritable)",
     "Writes to SIP-protected locations and the right is inherited by every child process. "
     "Any child (script, interpreter, helper) it spawns is a SIP bypass vector."),
    ("com.apple.rootless.install", 95, "SIP bypass",
     "Can modify SIP-protected files (/System, /usr...)."),
    ("com.apple.rootless.storage.*", 70, "SIP-protected storage",
     "Writes to a rootless storage class (e.g. TCC, com.apple.KernelExtensionManagement)."),
    ("com.apple.rootless.restricted-block-devices", 75, "raw block devices",
     "Raw access to protected block devices."),
    ("com.apple.rootless.kext-secure-management", 85, "kext management", "Manage kernel extensions under SIP."),
    ("com.apple.private.apfs.revert-to-snapshot", 85, "SSV modification", "Revert the sealed system snapshot."),
    ("com.apple.private.apfs.create-sealed-snapshot", 85, "SSV modification", "Create a sealed system snapshot."),
    ("com.apple.private.security.kext-management", 85, "kext loading", "Load/unload kernel extensions."),
    ("com.apple.private.kernel.*", 60, "kernel interfaces", "Private kernel interfaces."),
    ("com.apple.private.amfi.*", 60, "AMFI", "Private AppleMobileFileIntegrity interfaces."),
    ("com.apple.private.security.storage-exempt.heritable", 85, "storage exemption (heritable)",
     "Bypasses storage/data-vault protections, inherited by children."),
    ("com.apple.private.security.storage.*", 55, "protected storage", "Access to a protected storage class."),
    ("com.apple.private.security.syspolicy.*", 70, "Gatekeeper/syspolicy",
     "Talks privileged syspolicyd interfaces (Gatekeeper / notarization / quarantine)."),
    ("com.apple.private.security.no-sandbox", 30, "no sandbox", "Explicitly excluded from the platform sandbox."),
    ("com.apple.private.security.clear-library-validation", 60, "can disable LV",
     "Can turn off library validation at runtime (csops). Often makes dlopen hijacks possible."),
    # --- TCC -----------------------------------------------------------------
    ("com.apple.private.tcc.manager", 95, "TCC manager", "Can grant/revoke TCC permissions for any app."),
    ("com.apple.private.tcc.manager.access.*", 80, "TCC manager (partial)", "Can modify TCC access for some services."),
    ("com.apple.private.tcc.allow", 70, "TCC pre-approved",
     "Pre-approved TCC services (no prompt). Value lists the services."),
    ("com.apple.private.tcc.allow.overridable", 50, "TCC pre-approved (overridable)", "Overridable TCC pre-approval."),
    ("com.apple.private.tcc.allow-prompting", 30, "TCC prompting", "Allowed to prompt for TCC services."),
    # --- Process / memory -----------------------------------------------------
    ("com.apple.system-task-ports", 95, "task ports of any process",
     "Can get the task port of any process (except kernel): full code injection everywhere."),
    ("com.apple.system-task-ports.*", 80, "task ports", "Task port access (control/read/inspect variant)."),
    ("task_for_pid-allow", 90, "task_for_pid", "Can call task_for_pid on other processes."),
    ("com.apple.security.cs.debugger", 60, "debugger", "Can debug processes that have get-task-allow."),
    ("com.apple.private.cs.debugger", 70, "debugger (private)", "Private debugger entitlement."),
    ("com.apple.security.get-task-allow", 0, "debuggable",
     "Other processes may get its task port (injection DOOR, not prize)."),
    ("com.apple.private.responsibility.set-arbitrary", 50, "responsibility spoof",
     "Can set arbitrary responsible process (TCC attribution confusion)."),
    ("com.apple.private.spawn-*", 40, "privileged spawn", "Privileged posix_spawn attributes."),
    # --- Code signing relaxations (DOORS) --------------------------------------
    ("com.apple.security.cs.disable-library-validation", 0, "no library validation",
     "Loads libraries signed by anyone / unsigned: dylib injection door."),
    ("com.apple.security.cs.allow-dyld-environment-variables", 0, "DYLD env allowed",
     "Honors DYLD_* variables despite hardened runtime: DYLD_INSERT_LIBRARIES door."),
    ("com.apple.security.cs.allow-unsigned-executable-memory", 0, "unsigned exec memory", "Weakens W^X."),
    ("com.apple.security.cs.disable-executable-page-protection", 0, "no page protection", "Disables code page protections."),
    ("com.apple.security.cs.allow-jit", 0, "JIT", "MAP_JIT allowed."),
    # --- Data / credentials ---------------------------------------------------
    ("com.apple.private.icloud-account-access", 70, "iCloud account", "Access to the iCloud account / tokens."),
    ("com.apple.private.accounts.*", 50, "accounts", "Private Accounts framework access."),
    ("keychain-access-groups", 20, "keychain groups", "Keychain access groups (check for '*' or broad groups)."),
    ("com.apple.keystore.*", 60, "keystore", "AppleKeyStore / data protection classes."),
    ("com.apple.private.security.storage.Mail", 60, "Mail data", "Access to Mail storage."),
    ("com.apple.private.security.storage.Messages", 60, "Messages data", "Access to Messages storage."),
    ("com.apple.private.security.storage.Safari", 60, "Safari data", "Access to Safari storage."),
    ("com.apple.private.security.storage.Photos", 60, "Photos data", "Access to Photos storage."),
    # --- Install / admin --------------------------------------------------------
    ("com.apple.private.admin.writeconfig", 60, "writeconfig", "Privileged system configuration writes."),
    ("com.apple.private.xpc.launchd.job-manager", 60, "launchd job manager", "Manage launchd jobs."),
    ("com.apple.private.AuthorizationServices", 60, "silent authorization rights",
     "Gets the listed authorization rights without a prompt. With system.install.apple-software it installs "
     "Apple-signed packages, whose scripts run as root."),
    ("com.apple.private.xpc.role-account", 40, "role account XPC", "XPC service launched under another account."),
    ("com.apple.private.nullfs_allow", 50, "nullfs mounts", "Can mount one folder over another (App Translocation)."),
    ("com.apple.private.package-script-service.*", 60, "package scripts", "Runs installer package scripts."),
    ("com.apple.private.installer.*", 55, "installer", "Privileged installer interfaces."),
    ("com.apple.private.security.installer", 60, "installer", "Installer privileges."),
    ("com.apple.private.endpoint-security.*", 70, "Endpoint Security", "Private Endpoint Security interfaces."),
    ("com.apple.developer.endpoint-security.client", 70, "ES client", "Endpoint Security client (sees every exec/open)."),
    ("com.apple.developer.system-extension.install", 30, "system extensions", "Can install system extensions."),
    ("com.apple.private.iokit.*", 25, "IOKit private", "Private IOKit user clients (kernel attack surface)."),
    ("com.apple.private.network.*", 20, "network private", "Private networking interfaces."),
    ("com.apple.private.nvram.*", 50, "NVRAM", "Read/write protected NVRAM variables."),
    ("com.apple.private.applesauce.*", 20, "private", "Private Apple entitlement."),
    # --- Sandbox ---------------------------------------------------------------
    ("com.apple.security.temporary-exception.sbpl", 35, "custom sandbox SBPL",
     "Raw SBPL injected into its sandbox profile: review for sandbox escape primitives."),
    ("com.apple.security.temporary-exception.mach-lookup.global-name", 25, "sandbox mach-lookup exceptions",
     "Sandboxed but can talk to extra global mach services (sandbox escape surface)."),
    ("com.apple.security.temporary-exception.files.absolute-path.read-write", 25, "sandbox file exceptions",
     "Sandboxed but writes absolute paths outside its container."),
    ("com.apple.security.temporary-exception.*", 15, "sandbox exception", "Sandbox temporary exception."),
    ("com.apple.security.automation.apple-events", 25, "Apple Events", "May send Apple Events (automation)."),
]

# TCC services: (service, weight, capability)
TCC_SERVICES: Dict[str, Tuple[int, str]] = {
    "kTCCServiceAll": (95, "ALL TCC services"),
    "kTCCServiceSystemPolicyAllFiles": (90, "Full Disk Access"),
    "kTCCServiceSystemPolicySysAdminFiles": (70, "admin files"),
    "kTCCServiceEndpointSecurityClient": (85, "Endpoint Security (implies FDA)"),
    "kTCCServiceSystemPolicyAppBundles": (60, "modify app bundles"),
    "kTCCServiceSystemPolicyAppData": (55, "other apps' data"),
    "kTCCServiceAccessibility": (75, "Accessibility (UI control)"),
    "kTCCServicePostEvent": (60, "post input events"),
    "kTCCServiceListenEvent": (55, "keylogging (input monitoring)"),
    "kTCCServiceScreenCapture": (60, "screen recording"),
    "kTCCServiceAppleEvents": (50, "Apple Events automation"),
    "kTCCServiceCamera": (50, "camera"),
    "kTCCServiceMicrophone": (50, "microphone"),
    "kTCCServicePhotos": (45, "Photos"),
    "kTCCServiceAddressBook": (45, "Contacts"),
    "kTCCServiceCalendar": (35, "Calendar"),
    "kTCCServiceReminders": (25, "Reminders"),
    "kTCCServiceLocation": (45, "location"),
    "kTCCServiceSystemPolicyDesktopFolder": (35, "Desktop"),
    "kTCCServiceSystemPolicyDocumentsFolder": (35, "Documents"),
    "kTCCServiceSystemPolicyDownloadsFolder": (30, "Downloads"),
    "kTCCServiceSystemPolicyNetworkVolumes": (20, "network volumes"),
    "kTCCServiceSystemPolicyRemovableVolumes": (20, "removable volumes"),
    "kTCCServiceDeveloperTool": (40, "developer tool (runs unsigned code w/o Gatekeeper)"),
    "kTCCServiceFileProviderDomain": (20, "file providers"),
    "kTCCServiceBluetoothAlways": (20, "Bluetooth"),
    "kTCCServiceSpeechRecognition": (20, "speech recognition"),
    "kTCCServiceMediaLibrary": (20, "media library"),
}

# Imports that tell us something about the binary behaviour.
IMPORT_GROUPS: Dict[str, List[str]] = {
    "xpc_server": ["_xpc_connection_create_mach_service", "_xpc_main", "_OBJC_CLASS_$_NSXPCListener",
                   "_xpc_connection_set_event_handler", "_xpc_listener_create"],
    "own_listener": ["_xpc_connection_create_mach_service", "_xpc_main", "_xpc_listener_create"],
    "message_port": ["_CFMessagePortCreateLocal"],
    "mig_server": ["_mach_msg_server", "_mach_msg_server_once", "_dispatch_mig_server"],
    "xpc_pid_check": ["_xpc_connection_get_pid"],
    "xpc_audit_token": ["_xpc_connection_get_audit_token", "_SecTaskCreateWithAuditToken",
                        "_xpc_connection_set_peer_code_signing_requirement",
                        "_SecCodeCopyGuestWithAttributes", "_audit_token_to_pid",
                        "_xpc_connection_set_peer_entitlement_exists_requirement",
                        "_xpc_connection_set_peer_platform_identity_requirement",
                        "_xpc_connection_set_peer_team_identity_requirement",
                        "_xpc_connection_set_peer_lightweight_code_requirement",
                        "_xpc_connection_copy_entitlement_value", "_SecTaskCopyValueForEntitlement"],
    "client_entitlement": ["_xpc_connection_copy_entitlement_value", "_xpc_copy_entitlement_for_token",
                           "_xpc_connection_set_peer_entitlement_exists_requirement",
                           "_xpc_connection_set_peer_entitlement_matches_value_requirement"],
    "sec_task": ["_SecTaskCreateWithAuditToken", "_SecTaskCopyValueForEntitlement",
                 "_SecTaskCopyValuesForEntitlements"],
    "process_spawn": ["_system", "_popen", "_execve", "_execv", "_execvp", "_execl", "_execlp",
                      "_posix_spawn", "_posix_spawnp", "_OBJC_CLASS_$_NSTask", "_NSTask",
                      "_AuthorizationExecuteWithPrivileges"],
    "shell": ["_system", "_popen"],
    "dlopen": ["_dlopen", "_NSAddImage", "_CFBundleLoadExecutable", "_OBJC_CLASS_$_NSBundle"],
    "authorization": ["_AuthorizationCopyRights", "_AuthorizationCreateFromExternalForm",
                      "_AuthorizationRightGet", "_AuthorizationCreate"],
    "smjobbless": ["_SMJobBless", "_OBJC_CLASS_$_SMAppService", "_SMJobSubmit"],
    "task_ports": ["_task_for_pid", "_processor_set_tasks", "_task_read_for_pid", "_task_name_for_pid"],
    "flag_ops": ["_chflags", "_lchflags", "_fchflags", "_chflagsat", "_setattrlist", "_fsetattrlist",
                 "_setattrlistat"],
    "xattr_ops": ["_removexattr", "_fremovexattr", "_setxattr", "_fsetxattr"],
    "perm_ops": ["_chmod", "_lchmod", "_fchmod", "_fchmodat", "_chown", "_lchown", "_fchown", "_fchownat",
                 "_acl_set_file", "_acl_set_link_np", "_acl_set_fd"],
    "path_move": ["_rename", "_renamex_np", "_renameat", "_renameatx_np", "_copyfile", "_fcopyfile", "_clonefile",
                  "_clonefileat", "_removefile", "_link", "_symlink"],
    "tempfile": ["_mktemp", "_mkstemp", "_mkstemps", "_mkdtemp", "_tmpnam", "_tempnam", "_tmpfile",
                 "_NSTemporaryDirectory"],
    "file_ops": ["_chmod", "_chown", "_rename", "_symlink", "_link", "_copyfile", "_unlink", "_mkdir"],
    "privileged_ids": ["_setuid", "_seteuid", "_setgid", "_setreuid"],
    "tcc_spi": ["_TCCAccessSetForBundle", "_TCCAccessPreflight", "_TCCAccessRequest", "_TCCAccessCopyInformation"],
    # --- groups used by the rules in patterns.py -------------------------------
    "env_read": ["_getenv", "_secure_getenv"],
    "arg_parsing": ["_getopt", "_getopt_long", "_getopt_long_only"],
    "conn_audit_token": ["_xpc_connection_get_audit_token"],
    "msg_audit_token": ["_xpc_dictionary_get_audit_token"],
    "async_dispatch": ["_dispatch_async", "_dispatch_async_f"],
    "static_code": ["_SecStaticCodeCreateWithPath", "_SecStaticCodeCreateWithPathAndAttributes"],
    "dynamic_code": ["_SecCodeCopyGuestWithAttributes", "_SecCodeCreateWithXPCMessage"],
    "pid_to_path": ["_proc_pidpath", "_proc_pidpath_audittoken"],
    "client_pid": ["_audit_token_to_pid", "_xpc_connection_get_pid"],  # often read only to log it
    "message_string": ["_xpc_dictionary_get_string"],
    "client_user": ["_xpc_connection_get_euid"],
    "own_user": ["_geteuid", "_getuid"],
    "requirement": ["_SecRequirementCreateWithString", "_SecRequirementCreateWithStringAndErrors"],
    "check_running": ["_SecCodeCheckValidity", "_SecCodeCheckValidityWithErrors", "_SecTaskValidateForRequirement",
                      "_SecCodeCopyGuestWithAttributes", "_SecCodeCreateWithXPCMessage",
                      "_xpc_connection_set_peer_code_signing_requirement"],
    "view_service": ["_NSViewServiceApplicationMain"],
    "sandbox_check": ["_sandbox_check", "_sandbox_check_by_audit_token", "_sandbox_check_by_uniqueid"],
    "self_sandbox": ["_sandbox_init", "_sandbox_init_with_parameters", "_sandbox_apply", "_sandbox_apply_container",
                     "_WFSandboxEnter", "_QLSandboxSetProfile", "_SFEnterSandbox", "_SYDEnterSandbox",
                     "_WBSInitializeSandboxWithEmbeddedProfile"],
    "mount": ["_mount", "_fmount", "_DADiskMount", "_DADiskMountWithArguments", "_DADiskMountWithArgumentsAndBlock",
              "_fs_snapshot_mount"],
    "unarchive": ["_archive_read_extract", "_archive_read_extract2", "_archive_write_disk_new", "_BOMCopierNew",
                  "_BOMCopierNewWithSys", "_BOMCopierCopy", "_BOMCopierCopyWithOptions",
                  "_AAExtractArchiveOutputStreamOpen", "_AAArchiveStreamProcess", "_unzOpen", "_unzOpen64"],
    # the calls of libquarantine are C names that already start with "_"
    "quarantine": ["__qtn_file_alloc", "__qtn_file_init", "__qtn_file_init_with_path", "__qtn_file_init_with_fd",
                   "__qtn_file_init_with_data", "__qtn_file_apply_to_path", "__qtn_file_apply_to_fd",
                   "__qtn_file_set_flags", "__qtn_proc_alloc", "__qtn_proc_apply_to_self", "__qtn_proc_init",
                   "__qtn_proc_init_with_self", "__qtn_proc_set_flags", "_qtn_file_alloc", "_qtn_file_apply_to_path",
                   "_qtn_file_apply_to_fd", "_qtn_proc_apply_to_self",
                   "_kCFURLQuarantinePropertiesKey", "_NSURLQuarantinePropertiesKey", "_kLSItemQuarantineProperties"],
    "appkit_main": ["_NSApplicationMain", "_OBJC_CLASS_$_NSApplication"],
    "dangerous_eval": ["_OBJC_CLASS_$_NSAppleScript", "_OBJC_CLASS_$_OSAScript", "_JSEvaluateScript",
                       "_OBJC_CLASS_$_JSContext", "_PyRun_SimpleString", "_luaL_loadstring"],
}

# XPC selector words that smell like dangerous privileged operations
DANGEROUS_SELECTOR_WORDS = ["install", "exec", "run", "launch", "command", "script", "shell", "write",
                            "remove", "delete", "move", "copy", "chmod", "chown", "permission", "path",
                            "load", "update", "upgrade", "uninstall", "kext", "plist", "helper", "file",
                            "tool", "privileged", "root", "admin", "setOwner", "createDirectory"]

ELECTRON_FUSES = [
    "RunAsNode", "EnableCookieEncryption", "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments", "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar", "LoadBrowserProcessSpecificV8Snapshot", "GrantFileProtocolExtraPrivileges",
]

# Apple Security Bounty buckets (macOS) we map findings to. Amounts change:
# always check https://security.apple.com/bounty/categories before reporting.
BOUNTY = {
    "tcc": "Apple ASB: TCC bypass (TCC Target Flag / sensitive data)",
    "sandbox": "Apple ASB: App Sandbox escape",
    "gatekeeper": "Apple ASB: Gatekeeper bypass",
    "logic": "Apple ASB: logic flaw bypassing security controls (LPE / SIP)",
    "kernel": "Apple ASB: kernel / kernel attack surface",
    "third_party": "Third-party vendor (not Apple ASB) - report to the vendor",
}

REFERENCES = {
    "dyld": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/index.html",
    "dylib_hijack": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.html",
    "electron": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-electron-applications-injection.html",
    "xpc": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-ipc-inter-process-communication/macos-xpc/macos-xpc-connecting-process-check/index.html",
    "pid_reuse": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-ipc-inter-process-communication/macos-xpc/macos-xpc-connecting-process-check/macos-pid-reuse.html",
    "tcc": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/index.html",
    "sip": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-sip.html",
    "launch_constraints": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-launch-environment-constraints.html",
    "sandbox": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-sandbox/index.html",
    "entitlements": "https://book.hacktricks.wiki/en/macos-hardening/macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.html",
    "bounty": "https://security.apple.com/bounty/categories",
}


def lookup_entitlement(key: str):
    """Return (weight, capability, description) for an entitlement key or None."""
    for k, w, cap, desc in ENTITLEMENTS:
        if k.endswith("*"):
            if key.startswith(k[:-1]):
                return w, cap, desc
        elif key == k:
            return w, cap, desc
    return None


def tcc_services_in_entitlements(ents: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for key in ("com.apple.private.tcc.allow", "com.apple.private.tcc.allow.overridable"):
        val = ents.get(key)
        if isinstance(val, list):
            out.extend(str(v) for v in val)
        elif isinstance(val, str):
            out.append(val)
    return out


def entitlement_truthy(ents: Dict[str, Any], key: str) -> bool:
    v = ents.get(key)
    if v is None or v is False:
        return False
    if isinstance(v, (list, dict, str)) and len(v) == 0:
        return False
    return True
