# MacHawkEye v2

**macOS attack-surface & privilege-escalation hunter for red teamers and bug bounty researchers.**

MacHawkEye scans a Mac (or an offline copy of one), parses every Mach-O with its own code-signature parser, joins it with
system context (TCC, launchd, XPC, auth.db, running processes, Electron fuses, trust caches) and ranks **attack paths**:

> *door* (how you get code into the binary) **×** *prize* (what that code gets: TCC, root, SIP bypass, task ports...)

Everything lives in one command: scan, interactive shell, web dashboard, SQL hunting, diffs between macOS versions and
bug-bounty report drafts.

**You don't have to run the commands yourself.** `machawkeye auto` scans, builds the SIP inheritance graph, **correlates
every finding into ranked attack paths** (*door* → *pivots* → *prize*), and — on a live Mac — **runs the verification
probes for you** and folds the verdicts back into the ranking. It thinks like a senior operator: pick the target worth
owning, then the easiest door into it, then how it is reached.

```
sudo machawkeye auto --active    # scan + correlate attack paths + verify the top ones, then rank them
machawkeye paths -d mac.db       # just the correlated attack paths from an existing scan
```

<img width="781" alt="legacy GUI" src="https://github.com/Trigii/MacHawkEye/assets/17181413/8f0b916a-21e9-41b5-9f84-7cf518853e01">

---

## Install

Python 3.8+ and **no third-party dependencies** (the Python shipped with the Xcode Command Line Tools works).

```bash
git clone https://github.com/Trigii/MacHawkEye && cd MacHawkEye
sudo ./mhe scan --system-only --serve   # recommended: runs the checkout directly, always up to date after git pull
```

`./mhe` needs no install and works the same with `sudo`. If you prefer a `machawkeye` command on your PATH, install it
**editable** so `git pull` keeps it current (`pip3 install .` makes a frozen copy that will not see updates):

```bash
python3 -m pip install --user --upgrade pip   # the Command Line Tools pip is too old for editable installs
python3 -m pip install --user -e .
machawkeye --version                          # prints the folder it runs from; it must be this checkout
```

For full coverage give your terminal **Full Disk Access** (to read the TCC databases) and run with `sudo` if you want
`/var/db/auth.db`. When run with `sudo`, writability is still evaluated for the *invoking* user (the attacker model),
not root. Optional: `pip3 install pyimg4` + [trustcache](https://github.com/CRKatri/trustcache) for `--trust-cache`.

macOS 27 moved the per-user TCC database to a protected folder that Full Disk Access does not open. The scan then warns
that user grants (camera, microphone, contacts...) are unknown, and apps that ask for them are not treated as worthless.
To include those grants, scan an offline disk image or pass a copy with `--tcc-db`.

## Quick start

```bash
sudo machawkeye auto --active -o mac.db   # the one-shot hunt: scan + correlate + verify + rank (see below)
machawkeye auto --no-scan -d mac.db       # re-correlate an existing scan, no live probing
machawkeye paths -d mac.db -v             # ranked attack paths with the commands that confirm each
machawkeye scan -o mac.db                 # full system scan (/, launchd, TCC, processes, helpers...)
machawkeye scan --system-only -o mac.db   # faster: OS/app/daemon locations only (minutes, not hours)
machawkeye overview -d mac.db             # summary + top targets
machawkeye findings -d mac.db -s high -v  # best leads with "how to verify" commands
machawkeye show -d mac.db tccd            # full dossier of a binary
machawkeye verify -d mac.db 42 --probe    # re-check finding #42 live: checklist, verdict, adjusted severity
machawkeye shell -d mac.db                # interactive hunting shell
machawkeye serve -d mac.db --open         # web dashboard (now with an "Attack paths" tab)
```

### Autonomous hunt & correlated attack paths

A single finding is one fact (a hijackable dylib here, a writable launchd plist there, a SIP-heritable daemon
elsewhere). `machawkeye auto` joins them into **attack paths** the way an operator triages:

```
door(s)  ->  [ reachability / SIP-inheritance pivots ]  ->  prize
```

* **prize** — what owning the target gives (root, SIP bypass, a TCC grant, a task port, strong entitlements).
* **doors** — the findings that get attacker code into it (dylib hijack, `DYLD_INSERT`, Electron fuse, task port,
  weak XPC server, writable file…), **ranked by how easy each one is**, and grouped under the target so one binary with
  five doors is one path, not five findings.
* **pivots** — if the target inherits `com.apple.rootless.install.heritable` from a parent (the Floro
  `system_installd -> shove` shape), the whole inheritance chain is spliced in.
* **reachability** — how the target actually gets started (launchd `RunAtLoad`/`KeepAlive`/interval, an on-demand mach
  service, a directly launchable app/CLI, a stored verified trigger), i.e. whether the attacker can *fire* the door.

Each path carries a correlated severity, a confidence, a ranking score, and the exact `machawkeye` commands that confirm
it. With `--active` (live Mac, `sudo`) the orchestrator **runs those commands itself**: it discovers a trigger
(`triggers --auto`), runs the right harmless probe for the door (a suspended-spawn `task_for_pid` for task-port doors, a
read-only `eslogger` trace with canary symlinks for filesystem / race / SIP doors), stores the verdict, and
re-correlates so confirmed paths rise and refuted ones drop. Active tests are opt-in and never modify the system
(spawned processes start suspended and are killed, canary symlinks are cleaned up). A traced service that is
not running is started with `launchctl kickstart`, never `-k`, so nothing already running is restarted. The list
ends with how each live test finished: a test whose target never ran rules nothing out. Without `--active`, or on a
non-macOS host / offline sysroot, steps 1–3 and the ranking still run — that is the correlation brain, and it needs no
Mac.

```
machawkeye paths -d mac.db --md > paths.md   # the same ranking as Markdown (also in `report -f md`)
machawkeye paths -d mac.db --json            # machine-readable, for pipelines / the dashboard
```

### Scope, exclusions and progress

A full scan walks `/` but **prunes noise by default**: `node_modules`, `.git`, `.venv`/`venv`, `__pycache__`, caches,
Trash, Time Machine folders, and inside every home `Library/CloudStorage` (OneDrive, Dropbox, Google Drive...),
`Library/Mobile Documents` (iCloud), `Library/Caches`, `Library/Containers`, `Library/Group Containers`,
`Library/Developer`, Photos/Music/Movies. Cloud-only (dataless) files are never opened, so the scan never triggers
downloads.

| Flag | Effect |
|---|---|
| `--system-only` | only `/Applications`, `/System`, `/Library`, `/usr`, `/bin`, `/sbin`, `/opt`, `/private/etc`, `~/Applications`, plus every launchd program, running process and privileged helper |
| `--exclude PATH` | skip an extra directory (repeatable, `~` is expanded) |
| `--include-home-noise` | do not prune the home-folder locations listed above |
| `--limit N` | stop after N binaries (quick smoke test) |

Progress is printed per phase (`1/4 context`, `2/4 discovery`, `3/4 analysis`, `4/4 rules`) with elapsed time, and
percentage, rate and ETA once the total is known.

### What it finds

| Rule | Attack path |
|---|---|
| `INJ-DYLD-INSERT` | `DYLD_INSERT_LIBRARIES` honored + no library validation on a binary with TCC / private entitlements |
| `INJ-DYLIB-HIJACK` | linked dylib missing, writable, or shadowed by an earlier `@rpath` entry the user can create (root daemons = LPE) |
| `INJ-RELOCATE-HIJACK` | relative imports + LV off + **no launch constraints** → copy the binary next to a malicious dylib, entitlements travel with it |
| `INJ-DLOPEN` | runtime `dlopen`/`NSBundle` loading with LV off on a valuable binary |
| `INJ-TASK-PORT` | `get-task-allow` on a binary that holds something worth stealing |
| `INJ-ELECTRON` | Electron fuses `RunAsNode`, `NODE_OPTIONS`, `--inspect`, ASAR integrity → JS injection inheriting the app's TCC |
| `XPC-CLIENT-CHECK` | privileged XPC server that validates clients by **PID** (PID-reuse race) or not at all; lists `...withReply:` methods that look dangerous |
| `XPC-PRIV-METHODS` | root helper exposing powerful methods (check the code requirement it enforces) |
| `IPC-TCC-DEPUTY` | TCC-entitled binary with mach services / URL schemes / AppleScript / document handlers (confused deputy); low when the only input is mach services and the code can check an entitlement of the client |
| `AUTH-WEAK-RULE` | authorizationdb rights of a component granted to everyone |
| `FS-LAUNCHD-WRITABLE` | writable launchd plist, program, missing-but-creatable program or script argument (daemon → root) |
| `FS-WRITABLE-PRIV-BINARY` | user-writable SUID / root / TCC-holding binary (notes path-based TCC grants) |
| `FS-TMP-RACE` | root process with hardcoded `/tmp`, `/Users/Shared` paths (symlink / TOCTOU); on arm64 it reads the open flags in the code (see [How temp paths are opened](#how-temp-paths-are-opened)) |
| `SUID-NONAPPLE` | third-party setuid-root binaries, with `system()`/rpath/`LC_DYLD_ENVIRONMENT` notes |
| `SIP-HERITABLE-SPAWN` | `com.apple.rootless.install.heritable` + spawns children → children inherit the SIP bypass |
| `SANDBOX-EXCEPTIONS` | sandbox temporary exceptions (mach-lookup, files, raw SBPL) |
| `PLATFORM-NO-LAUNCH-CONSTRAINTS` | very powerful Apple binary without launch constraints |
| `XPC-SANDBOX-REACH` | XPC service inside a system framework that any sandboxed app can start (`ServiceType` Application), with no visible client check |
| `SANDBOX-MACH-REACH` | service that macOS lets a sandboxed app call, takes locations or archives and shows no client check (from `machawkeye reach`) |
| `XPC-PATH-CHECK` | privileged XPC server that identifies its client by the file at its path instead of the running process |
| `XPC-WEAK-REQUIREMENT` | client requirement such as `anchor apple`, which any Apple-signed program meets |
| `XPC-TOKEN-RACE` | the audit token of the connection may be read outside the message it belongs to |
| `XPC-UNSAFE-DECODE` | privileged server that unarchives without secure coding or evaluates a received `NSPredicate` |
| `IPC-MOUNT-RACE` | root service that checks a path for its client and then mounts or moves it |
| `INJ-PLUGIN-DIR` | valuable program that loads plug-ins from a folder with library validation off |
| `INJ-SAVED-STATE` | valuable app that restores its windows without secure coding |
| `ENV-PATH-CONTROL` | valuable program that takes file paths from environment variables |
| `ENT-CLI-DEPUTY` | entitled Apple command line tool that anyone can run |
| `SIP-ROOT-INPUT` | SIP-capable program that uses folders root can write |
| `GK-QUARANTINE-LOSS` | program that extracts archives and never mentions quarantine |
| `FS-DAEMON-IN-APP` | root daemon whose program sits inside an app in `/Applications` |
| `SCRIPT-ROOT-UNSAFE` | shell script run by a root launchd job that uses shared temp paths or files the attacker can change |
| `INFO-*` | privileged IPC servers calling `system()`, `LC_DYLD_ENVIRONMENT`, unsigned root daemons |

Each finding has severity, evidence, a **how-to-verify** hint, references and the
[Apple Security Bounty](https://security.apple.com/bounty/categories) bucket it could map to (TCC bypass, sandbox escape,
Gatekeeper, logic/LPE...) or *third-party vendor* when the code is not Apple's.

### What it extracts per binary (pure Python, works offline on any OS)

* fat/thin slices, file type, PIE, `__RESTRICT`, encryption, platform/min OS/SDK
* code signature: identifier, team ID, signer & certificate chain, ad-hoc/linker-signed, CS flags, hardened runtime,
  exec-seg flags, **cdhash**, XML and DER **entitlements**, **launch constraints**, platform binary
* dylibs (load/weak/reexport/upward/lazy), `LC_RPATH`, `LC_DYLD_ENVIRONMENT` and full `@rpath/@executable_path/@loader_path`
  resolution with dyld shared cache awareness
* imported symbols (symtab + chained fixups) grouped by meaning: XPC server, PID vs audit-token checks, spawn/shell,
  dlopen, Authorization, SMJobBless, task ports, TCC SPI, script engines
* Objective-C selectors that look like NSXPC methods and validation markers
  (`processIdentifier`, `auditToken`, `setCodeSigningRequirement:`)
* embedded `__info_plist` / `__launchd_plist` (privileged helpers' `SMAuthorizedClients`)
* interesting strings: temp paths, shells, interpreters, DYLD variables
* owner/mode/SUID/ACLs/xattrs and **writability for the attacker user** (file or parent dir)

System context: launchd daemons/agents (system, user and **bundle-embedded SMAppService** jobs), mach services, running
processes and their users, TCC grants (user + system DB, bundle-id and path clients), authorization rules, privileged
helper tools, app bundles (URL schemes, document types, XPC services, `SMPrivilegedExecutables`), Electron fuses, trust
caches.

## Verifying findings

A finding is a static lead. `machawkeye verify` re-checks it on the live Mac and produces a checklist where every
item is **confirmed**, **refuted**, **manual**, **warn** or **info**. It ends with a verdict and an adjusted
severity, both stored in the database. The finding's severity and triage status are updated, and the bounty draft
(`report --finding <id>`) gets a *Verification* section.

```bash
machawkeye verify -d mac.db 42                       # one finding (id), read-only checks
machawkeye verify -d mac.db SIP-HERITABLE-SPAWN --all  # every finding of a rule (or a path substring)
machawkeye verify -d mac.db -s high                  # all high+ findings
sudo machawkeye verify -d mac.db 42 --probe          # + harmless active tests
sudo machawkeye verify -d mac.db 57 --trace 30 --trigger-cmd 'open -a Automator'   # + eslogger exec trace
```

Checks run on every finding:
- the target still exists, and its cdhash is unchanged since the scan;
- our entitlements match `codesign -d --entitlements`;
- the rule still fires on the live file and permissions;
- what the attacker gains beyond the user: entitlements, TCC grants, root, sandbox. If it gains nothing, the
  verdict is "likely no impact";
- the macOS build is the same as at scan time, and SIP is on;
- manual items: check Apple's security notes for novelty, then reproduce on an up-to-date VM with SIP on and a
  snapshot.

Rule-specific checks:

| Rule | Automated checks |
|---|---|
| `INJ-TASK-PORT` | get-task-allow still present, Developer Tools access (`DevToolsSecurity`, `_developer`), platform-binary task-port restriction. `--probe` spawns the target **suspended** (no code runs), calls `task_for_pid` + `thread_create` as the attacker uid, then kills it |
| `SIP-HERITABLE-SPAWN` | heritable entitlement, spawn APIs, interpreters whose environment carries code (zsh `.zshenv`, `PERL5OPT`, `PYTHONPATH`, `NODE_OPTIONS`...), referenced paths the attacker can write or squat, who can reach it (launchd job, mach services, host framework of an XPC service, client-check markers). `--trace N` runs `eslogger exec fork` (root + Full Disk Access) while `--trigger-cmd` runs as the attacker, lists the children and flags attacker-controlled interpreters and arguments |
| `FS-TMP-RACE` and any root / SIP-heritable target | with `--trace`: filesystem activity of the target and its children (see below); with `--probe-tmp`: canary symlinks on its predictable temp paths |
| `FS-LAUNCHD-WRITABLE`, `INJ-DYLIB-HIJACK`, `FS-WRITABLE-PRIV-BINARY` | the writable/creatable path is re-checked live: reproducing it confirms the finding |
| others | common checks + the rule's exploitation steps as a manual item |

Verdicts:
- **refuted**: a blocking precondition is gone. Severity drops to `info` and the status becomes `false-positive`.
- **no impact**: severity drops to `low`.
- **confirmed**: a live test or a live permission check proved it. The status becomes `confirmed`.
- **manual**: the static preconditions hold. For platform binaries with get-task-allow, severity drops one level
  until a probe proves the task port is usable.

In the dashboard, open a finding and click **Verify** or **Verify + probes**. Probes need the dashboard to be started
with `sudo`. In the shell, use `verify <id> [--probe] [--trace N]`.

### Filesystem activity (`--trace`, `fstrace`)

With `--trace N`, `verify` runs `eslogger` for N seconds. It subscribes to exec, fork, open, create, rename, link,
unlink, truncate, write, mmap and readlink, and keeps only the events of the target and its children while
`--trigger-cmd` runs as the attacker. It then flags what an unprivileged user can abuse:

| Flag | Meaning |
|---|---|
| critical | a privileged process execs / mmaps code from an attacker-writable path |
| high | it opens for write without `O_NOFOLLOW`/`O_EXCL`, or creates a file, in `/tmp`, `/var/tmp`, `/Users/Shared` or another attacker-writable dir; or it renames / links from an attacker-controlled source |
| medium | it reads a file the attacker can plant, or unlinks / truncates / writes / resolves an attacker-replaceable path |
| low | it is protected by `O_NOFOLLOW` or `O_EXCL` (pre-creating the path is a DoS at most) |

Each event records the euid and the open flags.

`--probe-tmp` turns a candidate into proof, safely:
1. For each **predictable path that does not exist** inside a world-writable temp dir, it plants a symlink to a
   canary file the tool owns. Missing parent directories are created as attacker-owned decoy dirs.
2. It runs the trace and the trigger.
3. It reports whether the target followed a link (canary touched) or wrote into a decoy dir.
4. It removes everything it created.

Existing files are never touched, but run it in a VM snapshot anyway.

`fstrace` does the same for any binary without a scan database:

```bash
sudo machawkeye fstrace /usr/libexec/somed -t 30 --trigger-cmd '<trigger>' --probe-tmp --privileged
```

The flagged operations appear in the dashboard's verification panel and in the bounty draft.

## How temp paths are opened

A fixed path in `/tmp` is only useful if the program opens it in a way a planted link can redirect. For arm64
binaries the scan finds the code that loads each path, follows it to the call that receives it and reads the
constant flags. No disassembler is needed.

| Verdict | What the code does | Effect |
|---|---|---|
| `write` | writes through links, e.g. `open(O_WRONLY\|O_CREAT\|O_TRUNC)`, `fopen("w")`, `writeToFile:atomically:` | the path goes up in `machawkeye paths` |
| `limited` | only reads it, or refuses symlinks (`O_NOFOLLOW`), which does not stop a hard link | medium |
| `safe` | only creates it exclusively (`O_CREAT\|O_EXCL`), or checks or deletes it | low |
| `unknown` | the use could not be followed completely | severity unchanged |

`limited` and `safe` need every reference to the path to be understood. The scan follows a path through file URLs and
up to three levels of internal functions. A path that is stored in memory or built with a format string stays
`unknown`. "After an internal-build or installer check" means that
such a check runs before the call; the tool does not work out which side of it the call is on.

## SIP inheritance graph

`com.apple.rootless.install.heritable` passes the right to modify SIP-protected locations to **every process the
binary spawns, recursively**. Those children hold no entitlement themselves, so an entitlement scan misses them.
In the Floro bug, `system_installd` spawns `shove`, and `shove` removes the `restricted` flag from a path the attacker
redirected with a symlink.

During each scan MacHawkEye builds the graph from every heritable root. Each edge has a kind and a confidence:

| Edge | Evidence | Confidence |
|---|---|---|
| `observed` | seen at runtime (`machawkeye watch`, traces) | confirmed |
| `path` | the parent contains the child's absolute path (or bundle path) and imports a spawn API | high |
| `name` | the child is a helper (Resources/Helpers/Support...) of a framework or bundle the parent links or lives in, and the parent contains its file name (`pathForResource:@"shove"`) | medium |
| `bundle` | same location, name not found (only with `--low`) | low |

Every inheritor is evaluated as SIP-capable attack surface:
- `SIP-FLAG-OPS` (the Floro pattern): it calls chflags / setattrlist / removexattr / setxattr / chmod / chown /
  rename / copyfile. It is rated high when symlink-following variants are used together with flag ops or
  `com.apple.rootless` strings.
- `FS-TMP-RACE`: it uses predictable temp paths.
- `SIP-INHERITOR-WRITABLE`: the attacker can replace the binary or script.
- `SIP-INHERITOR-INTERPRETER`: it is sh/zsh/perl/python..., whose env and startup files are the Shrootless pattern.

Findings that come from a medium or low edge are capped until a trace confirms the edge.

```bash
machawkeye sipgraph -d mac.db                    # tree of every heritable root and what it spawns
machawkeye sipgraph -d mac.db --root system_installd
sudo machawkeye watch -d mac.db -t 600           # record who starts what (eslogger exec/fork) while you use the Mac
```

The dashboard has a **SIP graph** tab.

## Hunting the way past bugs were found

Most published macOS bugs come from a few repeated searches: following the children of an entitled daemon, reading
package scripts in bulk, listing XPC services a sandboxed app can start, and so on. `machawkeye methods` lists them with
the bugs behind each one, what usually makes a false lead, and how many findings of that kind your scan has. The full
list is in [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

```bash
machawkeye methods -d mac.db               # the twelve methods, with the findings of each in this scan
machawkeye methods client-identity         # one method in full, with links to the write-ups
```

### Installer packages

`machawkeye pkg` reads the scripts of `.pkg` files and flags lines that repeat a known mistake: `$USER` in a root
command, fixed paths in `/tmp`, programs run from the target volume. It works on any OS, and it does not run or
extract anything.

```bash
machawkeye pkg ~/Downloads/Some.pkg        # one package
machawkeye pkg ./packages -s high          # a whole folder; scripts shipped in several packages are shown once
```

The certificate in the package is read but not verified, and compiled programs inside `Scripts` are only listed.

## Target Flags: proof for a report

Apple pays the TCC row for a changed `integrity_flag` in a TCC database, and `tccutil flag check` shows it. MacHawkEye
runs your proof of concept between two checks:

```bash
machawkeye flag                                   # state of both flags, and whether this terminal could change them
machawkeye flag --poc './my_poc'                  # proven / not proven
machawkeye verify -d mac.db 42 --poc './my_poc'   # the same, stored with the finding and its report draft
machawkeye flag --crash ~/Library/Logs/DiagnosticReports/some.ips   # is the commpage target of this boot in a register?
```

A change does not count when something else explains it: the terminal has Full Disk Access (user database), SIP is off, or
the flag was already modified. The flags are never reset for you: `tccutil flag reset` does it.

Findings with `-v`, reports and drafts also show the reward row of each finding and the evidence Apple asks for.

## What a sandboxed app can reach

`machawkeye reach` answers which system services an app in the App Sandbox may call, and which are worth reading:

```bash
machawkeye reach -d mac.db                 # after a scan, on the same Mac (needs the Command Line Tools)
machawkeye reach -d mac.db --pid 1234      # the same for a running process, such as WebContent
```

It compiles a small app, signs it with the App Sandbox entitlement and asks macOS about each mach service of the scan, so
conditions and deny rules of the profile are applied. A second copy has the entitlements any developer may add. Only the
sandbox is asked: no service is looked up or started. The test app leaves an empty container named
`com.example.mhe.sandbox-probe` in `~/Library/Containers`.

Programs are ranked by what they hold (root, private rights, no sandbox), what they accept (locations, archives) and the
signs of a client check. Those without a visible check become `SANDBOX-MACH-REACH` findings. XPC services inside
frameworks do not need the profile's permission: see `XPC-SANDBOX-REACH`.

## What a web page or a remote sender can reach

`machawkeye surface` lists, from a scan, where an attack from outside meets the system. It is a reading and fuzzing list:
it does not say that anything is wrong, and it stores no findings.

```bash
machawkeye surface -d mac.db               # the first 25 rows of each part
machawkeye surface kernel -d mac.db --all  # one part, complete (also: browser, network; --json)
```

| Part | What it lists |
| --- | --- |
| `browser` | mach services that the WebKit profiles name (web page, GPU and network processes), the program behind each one, and whether it runs as root, has a sandbox or is a MIG server |
| `kernel` | driver classes that the App Sandbox and WebKit profiles let a process open, and the driver that has them |
| `network` | programs that receive messages or push notifications, preview or index files nobody opened, listen on a port, or open links and files with one click |

Profiles are read as text, so the lists are upper bounds: a condition, an import or a later deny is shown next to the
name. For a yes or no from macOS use `machawkeye reach`, with `--pid` for a running WebContent process. Classes that a
driver sets in code are listed without a driver, because kernel code is not read. The number is an order for reading.

## Gatekeeper test bench

`machawkeye gkbench` packs a harmless app (it only writes a marker file) in zip, tar, Apple Archive, disk image and
package files, including the shapes of past bugs: links, access lists, long paths, missing folder entries.

```bash
machawkeye gkbench build                  # test files in ~/mhe-gkbench
machawkeye gkbench run -o 27.3.json       # mark them as Safari does, open them, read the marks of what comes out
machawkeye gkbench run --launch           # also open the apps. VM only: dialogs appear, and press Done, never Open
machawkeye gkbench run --compare 27.3.json                      # what changed after an update
machawkeye gkbench run --handler './client {in} {out}'          # another program or service that extracts archives
machawkeye gkbench serve                  # the real thing: download the files with Safari...
machawkeye gkbench check ~/Downloads --launch                   # ...open them, then check them
```

`lead` means that a mark is missing, `bypass` that an app ran without approval. After each blocked app the bench closes the dialog
by ending `CoreServicesUIAgent`, which macOS starts again. Two control apps, one without the mark and
one with it, tell whether the answers can be trusted: when they fail, the results say `invalid`. The full reward needs a
file that Safari downloaded, so repeat any lead with `serve` and `check`.

## Trigger discovery

`machawkeye triggers <binary>` answers "how do I make it run?" without knowing the binary. It looks at:
- **its launchd job:** RunAtLoad/KeepAlive, StartInterval, calendar, WatchPaths/QueueDirectories (and whether you
  can touch them), LaunchEvents (notifyd → `notifyutil -p`), MachServices / sockets (on demand);
- **its parents:** the SIP graph and observed exec edges;
- **XPC services:** the app or framework that hosts it, and the binaries linking that framework;
- **references:** every scanned binary that contains its path, file name, bundle id or mach service names, plus how
  *that* binary is started (CLI tool → run it, app → `open -a`).

`--auto` tries the safe candidates one by one under an `eslogger exec` watch. It stores the first one that starts the
target, and `verify --trace` reuses it (or the trigger of the SIP root that spawns it) when no `--trigger-cmd` is
given. If nothing static works, run `machawkeye watch` while you use the Mac normally.

The dashboard's binary dossier has a **Find triggers** button.

### Runtime evidence for SIP bugs

`verify --trace` and `fstrace` also record setflags, setextattr, deleteextattr, setmode, setowner and setacl, and
they follow the unified log of the process (`log stream`). A privileged process gets flagged in three cases:
- **critical:** it changes metadata or writes **through a symlink the attacker controls**. The tool finds those
  links among the process arguments, the touched paths and paths mentioned in the logs (e.g.
  `/Applications/Install macOS X.app -> /Library/Application Support/com.apple.TCC`).
- **high:** it changes metadata of SIP-protected paths.
- **high:** it changes metadata of paths the attacker can replace.

## Interactive shell

```
$ machawkeye shell -d mac.db
mhe > findings high XPC*
mhe > use com.vendor.helper          # select a target
mhe com.vendor.helper > show         # dossier: prize, entitlements, dylibs, selectors, strings, findings
mhe com.vendor.helper > dylibs
mhe > ents *rootless*                # who holds an entitlement
mhe > mach com.apple.tccd            # who serves a mach service
mhe > q hijackable-dylibs            # saved hunting query
mhe > SELECT path FROM binaries WHERE lib_validation_off AND tcc_services LIKE '%AllFiles%'
mhe > triage 42 confirmed "works on 26.2"
mhe > draft 42 report.md             # bug bounty report draft
```

## Web dashboard

`machawkeye serve` (or `scan --serve`) starts a local, dependency-free dashboard: overview, findings with triage status,
binary dossiers, SQL hunting console with 30+ saved queries (including the legacy GUI prebuilt queries), entitlement and
mach-service explorers, exports and one-click bug-bounty drafts.

It binds to `127.0.0.1`, requires a per-run token on every API call (no CSRF from web pages), checks the `Host` header
(no DNS rebinding), escapes all scanned data (binaries are attacker controlled) and runs SQL on a read-only connection.

## Diff macOS versions

New entitlements, new daemons and dropped hardening are where new bugs live:

```bash
machawkeye scan -o 26.1.db        # before the update
machawkeye scan -o 26.2.db        # after the update / on the beta
machawkeye diff 26.1.db 26.2.db   # new findings, entitlement changes ranked by value, new mach services & jobs
```

The first part of the output sorts what is new by the row of Apple's bounty it could belong to, best leads first:

```bash
machawkeye diff 26.1.db 26.2.db --category sandbox   # one category, without a limit
```

| Category | What it compares |
| --- | --- |
| `gatekeeper`, `tcc`, `logic` | new findings, entitlements with a known value, new root services, protections gained or lost |
| `sandbox` | rules of the App Sandbox profile and its imports, services an app may newly reach, own sandboxes of other programs |
| `browser` | rules of the WebKit profiles |
| `kernel` | driver and user-client classes, and which of them the App Sandbox profile names |
| `network` | ports that launchd or a running program opens, link schemes and document types |
| `third_party` | the same changes in software that Apple does not pay for |

Profiles are read as text, not evaluated: a rule inside a condition is shown with its condition, and the number is an
order for reading, not a severity. Run `machawkeye reach` on both scans to add what macOS really allows. A rule that got
stricter is marked as a possible silent fix. Scans made before this version have no profiles, drivers or ports, and the
output says so.

The hardening section also lists programs that gained or lost a client check (entitlement, audit token, signature of
the running client, own sandbox). A check that appears in an update is often a silent fix: look at older releases and at
similar services that did not get it. Both scans must be made with this version or later.

## Offline analysis

```bash
machawkeye scan --sysroot /Volumes/MacintoshHD -o target.db   # mounted disk, image or copied filesystem
machawkeye analyze ./extracted/usr/libexec/somed              # single files, e.g. pulled from an IPSW
```

## Reports

```bash
machawkeye report -d mac.db -f html -o report.html   # also md, json, sarif
machawkeye report -d mac.db --finding 42             # Apple Security Bounty style draft for one finding
```

## Database

SQLite, one file per scan. Tables: `binaries` (one row per binary + full JSON dossier in `facts`), `findings`,
`entitlements`, `dylibs`, `imports`, `launchd_jobs`, `mach_services`, `bundles`, `tcc`, `processes`, `auth_rules`,
`scripts`, `sandbox_rules`, `drivers`, `listeners`, `scan_meta`. A legacy-compatible **`executables` view** keeps old MacHawkEye queries (`privileged`,
`injectable`, `noLibVal`, `allowDyldEnv`, `isAppleBin`...) working.

## Extending

* **Rules**: add a function decorated with `@rule("MY-RULE", "...")` in `machawkeye/rules.py` that yields `Finding`s.
  `f` contains all facts plus `prizes`, `lib_validation_off`, `dyld_env_allowed`, `run_as_root`, `tcc_grants`,
  `launchd_jobs`, `bundle_info`...
* **Knowledge**: entitlement and TCC values live in `machawkeye/knowledge.py`.
* **Queries**: add hunting queries to `machawkeye/queries.py`; they show up in the CLI, shell and dashboard.

## Tests

```bash
python3 -m unittest discover -s tests -v              # builds a synthetic macOS filesystem full of known bugs
python3 tests/verify_codesign.py mac.db 60            # on a Mac: cross-check cdhash/entitlements against codesign
```

CI (`.github/workflows/machawkeye.yml`) runs the suite on Linux and macOS and cross-checks the parser against `codesign`
on real Apple binaries.

## Notes for bug bounty hunters

* Findings are **leads**, not confirmed vulnerabilities: static analysis cannot see every runtime check. Use the
  how-to-verify hints and confirm with a PoC before reporting.
* The Apple Security Bounty only covers Apple software; third-party findings go to the vendor's own program.
  Amounts and categories change: check https://security.apple.com/bounty/categories.
* Only test systems you own or are authorised to assess.

---

## Legacy v1 (Objective-C engine + SwiftUI GUI)

The original engine (`MacHawkEye-engine/`) and GUI (`MacHawkEye-gui/`) are kept untouched for reference. v2 replaces them
and fixes issues found while reviewing them:

* `noLibVal` / `allowDyldEnv` used `!info[@"isRestricted"]` (an object nil check, always false), so library validation and
  DYLD analysis only ever came from entitlements.
* `isAppleBin` trusted the identifier prefix `com.apple`, which any ad-hoc signed binary can claim. v2 uses the
  certificate chain / platform flag.
* TCC and auth.db lookups built SQL with string formatting from the binary's identifier (SQL injection from a crafted
  binary), and `security authorizationdb read %@` / trust cache commands went through `sh -c` unquoted.
* The trust cache step wrote to fixed `/tmp` paths while running as root (symlink clobbering).
* Scripts were stored with the directory path instead of the script path; UTIs were only recorded when the bundle had
  URL schemes; `canInstallApps` looked for a misspelled right.
* A compiled `executable` was committed in the engine sources.

<details><summary>Legacy run instructions</summary>

```bash
./MacHawkEye-engine --user-tcc-db /tmp/TCC_user.db --system-tcc-db /tmp/TCC_system.db --auth-db /tmp/auth.db -o /tmp/executables.db
```

Open `MacHawkEye-gui` in Xcode, run it and set the DB path in the Configuration tab.
</details>
