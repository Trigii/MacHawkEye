"""End-to-end tests on synthetic Mach-O files and a fake macOS filesystem.

Run:  python3 -m unittest discover -s tests -v
"""
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import fakesys  # noqa: E402
import machobuilder as mb  # noqa: E402
from machawkeye import cli, db, diff, macho, queries, report, rules, verify, views  # noqa: E402
from machawkeye.scanner import ScanOptions, scan  # noqa: E402
from machawkeye.server import make_server  # noqa: E402


class MachOParserTest(unittest.TestCase):
    def test_full_signature_roundtrip(self):
        b = mb.build(dylibs=[("@rpath/Foo.dylib", "load"), ("/usr/lib/libz.dylib", "weak")],
                     rpaths=["@executable_path/../Frameworks"],
                     imports=["_xpc_connection_get_pid", "_system"], cstrings=["/tmp/x.log", "nothing"],
                     selectors=["doThing:withReply:", "processIdentifier"],
                     info_plist={"SMAuthorizedClients": ["identifier com.x"]}, team="TEAM123456",
                     cs_flags=0x10000, entitlements={"com.apple.private.tcc.allow": ["kTCCServiceCamera"]},
                     cms_cns=["Apple Root CA", "Developer ID Application: X (TEAM123456)"],
                     launch_constraints=True, restrict=True, dyld_env=["DYLD_FRAMEWORK_PATH=/tmp"])
        m = macho.parse_bytes(mb.fat(b, b))
        self.assertTrue(m.is_fat)
        self.assertEqual(len(m.slices), 2)
        s = m.preferred
        self.assertEqual(s.arch, "arm64")
        self.assertEqual(s.filetype, macho.MH_EXECUTE)
        self.assertEqual([(d.name, d.kind) for d in s.dylibs],
                         [("@rpath/Foo.dylib", "load"), ("/usr/lib/libz.dylib", "weak")])
        self.assertEqual(s.rpaths, ["@executable_path/../Frameworks"])
        self.assertIn("_xpc_connection_get_pid", s.imports)
        self.assertEqual(s.interesting_strings, ["/tmp/x.log"])
        self.assertEqual(s.xpc_selectors, ["doThing:withReply:"])
        self.assertEqual(s.objc_markers, ["processIdentifier"])
        self.assertEqual(s.info_plist["SMAuthorizedClients"], ["identifier com.x"])
        self.assertTrue(s.has_restrict_segment)
        self.assertEqual(s.dyld_environment, ["DYLD_FRAMEWORK_PATH=/tmp"])
        sig = s.signature
        cd = sig.primary
        self.assertEqual(cd.identifier, "com.test.bin")
        self.assertEqual(cd.team_id, "TEAM123456")
        self.assertIn("runtime", cd.flag_names)
        self.assertEqual(len(cd.cdhash), 40)
        self.assertEqual(sig.entitlements, {"com.apple.private.tcc.allow": ["kTCCServiceCamera"]})
        self.assertEqual(sig.launch_constraints, {"self": {"ccat": 1}})
        self.assertFalse(sig.is_adhoc)
        self.assertIn("Developer ID Application: X (TEAM123456)", sig.certificates)

    def test_sniff_and_garbage(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "bin")
            with open(p, "wb") as fh:
                fh.write(mb.build())
            self.assertEqual(macho.sniff(p), macho.MH_EXECUTE)
            q = os.path.join(d, "java.class")
            with open(q, "wb") as fh:
                fh.write(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 64)  # Java class, not fat
            self.assertIsNone(macho.sniff(q))
            with self.assertRaises(macho.MachOError):
                macho.parse(q)
            # truncated / corrupt files must not raise anything but MachOError
            t = os.path.join(d, "trunc")
            with open(t, "wb") as fh:
                fh.write(mb.build()[:200])
            try:
                macho.parse(t)
            except macho.MachOError:
                pass
        finally:
            shutil.rmtree(d)

    def test_der_entitlements(self):
        inner = b"\x30\x0b\x0c\x06key.ab\x01\x01\xff"
        dct = b"\xb0" + bytes([len(inner)]) + inner
        der = b"\x70" + bytes([3 + len(dct)]) + b"\x02\x01\x01" + dct
        self.assertEqual(macho.der_decode(der), {"key.ab": True})

    def test_real_samples_if_present(self):
        # Optional: real Developer ID signed binaries downloaded by CI/dev (not shipped in the repo)
        p = os.environ.get("MHE_REAL_SAMPLE")
        if not p or not os.path.exists(p):
            self.skipTest("set MHE_REAL_SAMPLE to a real Mach-O to run")
        m = macho.parse(p)
        self.assertTrue(m.slices)


class EndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mhe_test_")
        cls.root = os.path.join(cls.tmp, "fs")
        os.makedirs(cls.root)
        fakesys.build(cls.root)
        cls.db = os.path.join(cls.tmp, "scan.db")
        cls.meta = scan(ScanOptions(roots=["/"], sysroot=cls.root, output=cls.db, as_uid=fakesys.ATTACKER_UID,
                                    jobs=1, quiet=True))
        cls.con = db.connect(cls.db)
        rows = cls.con.execute("SELECT rule, path FROM findings").fetchall()
        cls.found = {(r[0], r[1].replace(cls.root, "")) for r in rows}

    @classmethod
    def tearDownClass(cls):
        cls.con.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def assertFinding(self, rule, path):
        self.assertIn((rule, path), self.found, "missing %s on %s; have %s" % (rule, path, sorted(self.found)))

    def test_expected_findings(self):
        self.assertFinding("INJ-DYLIB-HIJACK", "/usr/libexec/tccdeputyd")
        self.assertFinding("INJ-TASK-PORT", "/usr/bin/legacytool")
        self.assertFinding("SIP-HERITABLE-SPAWN", "/usr/bin/sipper")
        self.assertFinding("XPC-CLIENT-CHECK", "/Library/PrivilegedHelperTools/com.vendor.helper")
        self.assertFinding("FS-LAUNCHD-WRITABLE", "/Library/PrivilegedHelperTools/com.vendor.helper")
        self.assertFinding("FS-TMP-RACE", "/Library/PrivilegedHelperTools/com.vendor.helper")
        self.assertFinding("FS-LAUNCHD-WRITABLE", "/Library/LaunchDaemons/com.vendor.updater.plist")
        self.assertFinding("INJ-ELECTRON", "/Applications/Chat.app/Contents/MacOS/Chat")
        self.assertFinding("INJ-DYLD-INSERT", "/Applications/Notes2.app/Contents/MacOS/Notes2")
        if os.geteuid() == 0:  # creating a root-owned setuid file needs root
            self.assertFinding("SUID-NONAPPLE", "/usr/local/bin/suidtool")
        self.assertFinding("SANDBOX-EXCEPTIONS", "/Applications/Box.app/Contents/MacOS/Box")

    def test_no_false_positives_on_hardened(self):
        # legacytool has launch constraints: no relocation / no-LC finding
        self.assertNotIn(("PLATFORM-NO-LAUNCH-CONSTRAINTS", "/usr/bin/legacytool"), self.found)
        # absolute rpaths are not "relative" imports
        self.assertNotIn(("INJ-RELOCATE-HIJACK", "/usr/libexec/tccdeputyd"), self.found)
        # Chat has hardened runtime: no DYLD_INSERT finding
        self.assertNotIn(("INJ-DYLD-INSERT", "/Applications/Chat.app/Contents/MacOS/Chat"), self.found)

    def test_severities_and_context(self):
        sev = dict(self.con.execute("SELECT rule || path, severity FROM findings").fetchall())
        self.assertEqual(sev["XPC-CLIENT-CHECK" + self.root + "/Library/PrivilegedHelperTools/com.vendor.helper"],
                         "critical")
        b = views.binary(self.con, "Notes2")
        self.assertIn("kTCCServiceSystemPolicyAllFiles", b["tcc_services"])
        b = views.binary(self.con, "tccdeputyd")
        self.assertTrue(b["run_as_root"])
        self.assertEqual(b["mach_services"], "com.apple.tccdeputyd.xpc")
        self.assertTrue(b["is_apple"])
        chat = views.binary(self.con, "Chat.app")
        self.assertEqual(chat["bundle_info"]["electron_fuses"]["RunAsNode"], "enabled")
        self.assertEqual(chat["bundle_info"]["url_schemes"], ["chat"])

    def test_all_saved_queries_run(self):
        for q in queries.QUERIES:
            with self.subTest(q=q["id"]):
                db.query(self.con, q["sql"])
        legacy = db.query(self.con, "SELECT path FROM executables WHERE privileged='High' AND injectable='High'")
        self.assertTrue(legacy["rows"])

    def test_reports(self):
        for fmt in ("md", "html", "json", "sarif"):
            out = report.render(self.con, fmt)
            self.assertTrue(len(out) > 100, fmt)
        sarif = json.loads(report.render(self.con, "sarif"))
        self.assertTrue(sarif["runs"][0]["results"])
        fid = self.con.execute("SELECT id FROM findings WHERE rule='XPC-CLIENT-CHECK'").fetchone()[0]
        draft = report.bounty_draft(self.con, fid)
        self.assertIn("Steps to reproduce", draft)
        jid = self.con.execute("SELECT id FROM findings WHERE binary_id IS NULL").fetchone()[0]
        self.assertIn("Writable launchd job", report.bounty_draft(self.con, jid))

    def test_cli_commands(self):
        for argv in (["overview", "-d", self.db], ["findings", "-d", self.db, "-v"], ["show", "-d", self.db, "helper"],
                     ["ent", "-d", self.db, "*tcc*"], ["mach", "-d", self.db, "vendor"],
                     ["query", "-d", self.db, "top-findings"], ["queries"], ["rules"]):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(argv), 0, argv)
            self.assertTrue(buf.getvalue(), argv)

    def test_shell(self):
        from machawkeye.shell import Shell
        sh = Shell(self.db)
        buf = io.StringIO()
        with redirect_stdout(buf):
            for line in ("overview", "findings high", "top 5", "use tccdeputyd", "dylibs", "ents", "back",
                         "ents *rootless*", "q helpers", "filter root", "search Chat", "mach tcc",
                         "SELECT COUNT(*) FROM binaries", "triage 1 investigating looks real"):
                sh.onecmd(line)
        out = buf.getvalue()
        self.assertIn("Plugin.dylib", out)
        self.assertNotIn("error:", out)
        self.assertEqual(self.con.execute("SELECT status FROM findings WHERE id=1").fetchone()[0], "investigating")

    def test_diff(self):
        root2 = os.path.join(self.tmp, "fs2")
        os.makedirs(root2)
        fakesys.build(root2, variant=2)
        db2 = os.path.join(self.tmp, "scan2.db")
        scan(ScanOptions(roots=["/"], sysroot=root2, output=db2, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        # paths differ by sysroot prefix: compare root-relative by rewriting old paths
        tmpdb = os.path.join(self.tmp, "scan1_rebased.db")
        shutil.copy(self.db, tmpdb)
        c = db.connect(tmpdb)
        for t in ("binaries", "findings"):
            c.execute("UPDATE %s SET path=replace(path, ?, ?)" % t, (self.root, root2))
        c.commit()
        c.close()
        d = diff.diff(tmpdb, db2)
        changed = [x for x in d["entitlement_changes"] if x["path"].endswith("Box")]
        self.assertTrue(changed and "com.apple.private.tcc.manager" in changed[0]["added"])
        self.assertEqual(changed[0]["weight"], 95)


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mhe_srv_")
        root = os.path.join(cls.tmp, "fs")
        os.makedirs(root)
        fakesys.build(root)
        cls.db = os.path.join(cls.tmp, "scan.db")
        scan(ScanOptions(roots=["/"], sysroot=root, output=cls.db, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        cls.httpd, cls.app = make_server(cls.db, "127.0.0.1", 0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def req(self, path, body=None, token=True, host=None):
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path),
                                   data=json.dumps(body).encode() if body is not None else None)
        if token:
            r.add_header("X-MHE-Token", self.app.token)
        if host:
            r.add_header("Host", host)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_security_controls(self):
        self.assertEqual(self.req("/api/overview", token=False)[0], 403)
        self.assertEqual(self.req("/", host="attacker.example")[0], 403)
        code, body = self.req("/api/query", {"sql": "DELETE FROM findings"})
        self.assertEqual(code, 400)
        self.assertIn(b"readonly", body)

    def test_api(self):
        code, body = self.req("/")
        self.assertEqual(code, 200)
        self.assertIn(self.app.token.encode(), body)
        for p in ("/api/overview", "/api/findings?severity=critical,high", "/api/binaries?filter=root",
                  "/api/binary?id=1", "/api/queries", "/api/rules", "/api/ent?pattern=*tcc*", "/api/mach?pattern=vendor",
                  "/api/draft?id=1", "/api/report?format=html"):
            code, _ = self.req(p)
            self.assertEqual(code, 200, p)
        code, body = self.req("/api/query", {"id": "top-findings"})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(body)["rows"])
        self.assertEqual(self.req("/api/triage", {"id": 1, "status": "confirmed"})[0], 200)
        self.assertEqual(self.req("/api/triage", {"id": 1, "status": "<script>"})[0], 400)
        code, body = self.req("/api/verify", {"id": 1})
        self.assertEqual(code, 200, body)
        v = json.loads(body)
        self.assertIn(v["verdict"], ("confirmed", "refuted", "manual"))
        self.assertTrue(v["checks"])
        code, body = self.req("/api/verification?id=1")
        self.assertEqual(json.loads(body)["finding_id"], 1)
        self.assertEqual(self.req("/api/verify", {"id": 999999})[0], 404)


class DiscoveryTest(unittest.TestCase):
    def test_prunes_noise_dirs(self):
        from machawkeye.scanner import discover
        root = tempfile.mkdtemp()
        try:
            exe = mb.build(filetype=2)
            for rel in ("keep/tool", "node_modules/x/tool", ".venv/bin/tool",
                        "Users/u/Library/CloudStorage/OneDrive/tool"):
                fp = os.path.join(root, rel)
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "wb") as fh:
                    fh.write(exe)
                os.chmod(fp, 0o755)
            stats = {}
            found = [p for kind, p, _ in discover([root], [os.path.join(root, "Users/u/Library/CloudStorage")],
                                                  {2}, stats=stats) if kind == "macho"]
            self.assertEqual(found, [os.path.join(root, "keep/tool")])
            self.assertGreaterEqual(stats.get("pruned", 0), 3)
        finally:
            shutil.rmtree(root)


class VerifyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mhe_ver_")
        cls.root = os.path.join(cls.tmp, "fs")
        os.makedirs(cls.root)
        fakesys.build(cls.root)
        cls.db = os.path.join(cls.tmp, "scan.db")
        scan(ScanOptions(roots=["/"], sysroot=cls.root, output=cls.db, as_uid=fakesys.ATTACKER_UID, jobs=1, quiet=True))
        cls.con = db.connect(cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.con.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _one(self, rule, path_part=""):
        rows = [f for f in verify.resolve_finding(self.con, rule) if path_part in f["path"]]
        self.assertTrue(rows, "no %s finding" % rule)
        return rows[0]

    def test_task_port_platform_binary_needs_probe(self):
        f = self._one("INJ-TASK-PORT", "legacytool")
        v = verify.verify_finding(self.con, f)
        st = {c.id: c.status for c in v.checks}
        self.assertEqual(st["gta"], verify.CONFIRMED)
        self.assertEqual(st["impact"], verify.CONFIRMED)
        self.assertEqual(st["platform"], verify.WARN)
        self.assertEqual(st["probe"], verify.MANUAL)
        self.assertEqual(v.verdict, verify.MANUAL)
        self.assertEqual(v.severity_after, rules.SEVERITY_ORDER[rules.SEVERITY_ORDER.index(v.severity_before) + 1])

    def test_sip_heritable_checks(self):
        f = self._one("SIP-HERITABLE-SPAWN", "sipper")
        v = verify.verify_finding(self.con, f)
        st = {c.id: c for c in v.checks}
        self.assertEqual(st["spawn"].status, verify.CONFIRMED)
        self.assertEqual(st["interpreters"].status, verify.CONFIRMED)
        self.assertIn("PERL5OPT", st["interpreters"].detail)
        self.assertEqual(st["paths"].status, verify.CONFIRMED)  # /tmp/sipper.pl can be squatted
        self.assertEqual(st["trace"].status, verify.MANUAL)

    def test_live_permission_rule_confirms_and_saves(self):
        f = self._one("INJ-DYLIB-HIJACK", "tccdeputyd")
        v = verify.verify_finding(self.con, f)
        self.assertEqual(v.verdict, verify.CONFIRMED)
        verify.save(self.con, v, {})
        self.assertEqual(verify.latest(self.con, f["id"])["verdict"], verify.CONFIRMED)
        self.assertIn("## Verification", report.bounty_draft(self.con, f["id"]))
        self.assertEqual([x for x in views.findings(self.con) if x["id"] == f["id"]][0]["verdict"], "confirmed")

    def test_removed_binary_is_refuted_and_severity_drops(self):
        f = self._one("SIP-HERITABLE-SPAWN", "sipper")
        src = f["path"]
        os.rename(src, src + ".bak")
        try:
            v = verify.verify_finding(self.con, f)
        finally:
            os.rename(src + ".bak", src)
        self.assertEqual(v.verdict, verify.REFUTED)
        self.assertEqual(v.severity_after, "info")

    def test_parse_eslogger_children(self):
        tgt = "/usr/libexec/target"
        lines = [
            json.dumps({"process": {"executable": {"path": "/usr/libexec/launchd"}, "audit_token": {"pid": 1}},
                        "event": {"exec": {"target": {"executable": {"path": tgt}, "audit_token": {"pid": 50}},
                                           "args": [tgt]}}}),
            json.dumps({"process": {"executable": {"path": tgt}, "audit_token": {"pid": 50}},
                        "event": {"fork": {"child": {"audit_token": {"pid": 51}}}}}),
            json.dumps({"process": {"executable": {"path": tgt}, "audit_token": {"pid": 51}, "ppid": 50},
                        "event": {"exec": {"target": {"executable": {"path": "/bin/zsh"}, "audit_token": {"pid": 51}},
                                           "args": ["/bin/zsh", "/tmp/x.sh"]}}}),
            json.dumps({"process": {"executable": {"path": "/bin/ls"}, "audit_token": {"pid": 9}},
                        "event": {"exec": {"target": {"executable": {"path": "/bin/ls"}}, "args": ["ls"]}}}),
            "not json",
        ]
        res = verify.parse_eslogger(lines, tgt)
        self.assertEqual([c["path"] for c in res["children"]], ["/bin/zsh"])
        self.assertIn(50, res["target_pids"])

    def test_cli_verify_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["verify", "-d", self.db, "INJ-TASK-PORT", "--all", "--json", "--no-save"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out and out[0]["rule"] == "INJ-TASK-PORT")


class RulesUnitTest(unittest.TestCase):
    def test_derive_prizes(self):
        f = {"path": "/x", "entitlements": {"com.apple.private.tcc.allow": ["kTCCServiceSystemPolicyAllFiles"],
                                             "com.apple.security.cs.disable-library-validation": True},
             "hardened_runtime": True, "signed": True}
        rules.derive(f)
        self.assertTrue(f["lib_validation_off"])
        self.assertFalse(f["dyld_env_allowed"])
        self.assertEqual(f["prizes"][0]["cap"], "TCC Full Disk Access")

    def test_rules_never_crash_on_minimal_facts(self):
        f = {"path": "/x"}
        self.assertEqual(rules.evaluate(f), [])


if __name__ == "__main__":
    unittest.main()
