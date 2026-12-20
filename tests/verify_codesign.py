"""Cross-check MacHawkEye's pure-Python signature parser against Apple's `codesign` (macOS only).

usage: python3 tests/verify_codesign.py <scan.db> [N]
Picks N signed binaries from a scan and compares cdhash, team id, identifier and entitlements.
"""
import json
import plistlib
import random
import re
import sqlite3
import subprocess
import sys


def codesign_info(path):
    out = subprocess.run(["codesign", "-dvvv", path], capture_output=True, text=True).stderr
    info = dict(re.findall(r"^(CDHash|TeamIdentifier|Identifier)=(.*)$", out, re.M))
    ents = subprocess.run(["codesign", "-d", "--entitlements", ":-", path], capture_output=True).stdout
    try:
        info["entitlements"] = plistlib.loads(ents) if ents.strip() else {}
    except Exception:
        info["entitlements"] = None
    return info


def main():
    con = sqlite3.connect(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    rows = con.execute("SELECT path, cdhash, identifier, team_id, entitlements FROM binaries WHERE signed=1").fetchall()
    random.seed(1)
    sample = random.sample(rows, min(n, len(rows)))
    bad = 0
    for path, cdhash, ident, team, ents in sample:
        cs = codesign_info(path)
        problems = []
        if cs.get("CDHash") and cs["CDHash"].lower() != cdhash:
            problems.append("cdhash %s != %s" % (cdhash, cs["CDHash"]))
        if cs.get("Identifier") and cs["Identifier"] != ident:
            problems.append("identifier %s != %s" % (ident, cs["Identifier"]))
        t = cs.get("TeamIdentifier", "")
        if t and t != "not set" and t != team:
            problems.append("team %s != %s" % (team, t))
        if cs.get("entitlements") is not None and json.loads(ents) != json.loads(json.dumps(cs["entitlements"], default=str)):
            problems.append("entitlements differ")
        status = "OK " if not problems else "BAD"
        bad += bool(problems)
        print(status, path, "; ".join(problems))
    print("\n%d/%d mismatches" % (bad, len(sample)))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
