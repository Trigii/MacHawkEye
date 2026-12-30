"""What Apple pays for a kind of finding, and the evidence it asks for.

A finding stores only its bucket (``knowledge.BOUNTY``), so the label also works on databases made by older
versions. Amounts were read on 2026-12-27 and change: check the page before reporting.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .knowledge import BOUNTY

CATEGORIES_URL = "https://security.apple.com/bounty/categories"
AS_OF = "2026-12-27"

# bucket -> reward (short, one line) and the evidence that turns the lead into a report
REWARDS: Dict[str, Dict[str, Any]] = {
    "tcc": {
        "reward": "$5,000 with the TCC Target Flag ($10,000 if it also escapes the App Sandbox); $1,000 for protected "
                  "data without the flag",
        "evidence": ["Change integrity_flag in a TCC database from a program without Full Disk Access, then show "
                     "`tccutil flag check` (`machawkeye flag --poc '<command>'` does both)",
                     "For $10,000, start from an app with the App Sandbox entitlement",
                     "Without the flag: read protected data, such as a test photo, from an app that has no permission"]},
    "sandbox": {
        "reward": "$5,000 when shown only on macOS; the $100,000 and $500,000 rows start from an app on iPhone",
        "evidence": ["A sandboxed test app that reads, writes or runs something outside its container",
                     "Say whether the same service exists on iOS: that decides the row"]},
    "gatekeeper": {
        "reward": "$100,000 for a complete bypass with only a normal open; up to $10,000 with limited user interaction",
        "evidence": ["Download the file with Safari and show that it carries com.apple.quarantine",
                     "Open the app and show that it runs without a Gatekeeper check (`machawkeye gkbench` helps)",
                     "List every click: extra steps move it to the lower row"]},
    "logic": {
        "reward": "no row of its own on the categories page (root or SIP): Apple decides the amount",
        "evidence": ["A proof of concept run as a normal user on a default install with SIP on",
                     "If the result can reach a TCC database, capture the TCC Target Flag too: that has a fixed row"]},
    "kernel": {
        "reward": "depends on where the attack starts (app, web page, network or radio)",
        "evidence": ["A proof of concept that uses the kernel Target Flag, with its panic log"]},
    "third_party": {
        "reward": "not paid by Apple: look for the vendor's own programme",
        "evidence": ["Check the vendor's scope and disclosure policy before testing further"]},
}


# The rows of the categories page as places where an attack starts. Used to sort what is new between two versions of
# macOS; "bucket" is the matching kind of finding.
CATEGORIES: List[Dict[str, str]] = [
    {"id": "gatekeeper", "bucket": "gatekeeper", "title": "Gatekeeper"},
    {"id": "tcc", "bucket": "tcc", "title": "Privacy permissions (TCC)"},
    {"id": "sandbox", "bucket": "sandbox", "title": "App Sandbox"},
    {"id": "browser", "bucket": "", "title": "Browser (what a web page's process may reach)",
     "reward": "$300,000 for an escape from WebContent, $1,000,000 with the kernel; needs a bug in the browser first "
               "or a proof that starts inside WebContent"},
    {"id": "kernel", "bucket": "kernel", "title": "Kernel and drivers"},
    {"id": "network", "bucket": "", "title": "Network, without a click or with one",
     "reward": "from $350,000 without a click and $1,000,000 with the kernel after one click; the row starts from a "
               "phone number or an address, so an open port alone may not fit"},
    {"id": "logic", "bucket": "logic", "title": "Root and SIP"},
    {"id": "third_party", "bucket": "third_party", "title": "Third-party software"},
]
BETA_BONUS = ("the newer scan is a beta: Apple may add 50% for a bug that exists only in new features of a beta, "
              "reported before the beta ends")


def bucket(finding: Dict[str, Any]) -> str:
    text = finding.get("bounty") or ""
    return next((k for k, v in BOUNTY.items() if v == text), "")


def label(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """{"bucket", "reward", "evidence"} of a finding, or None when it has no known bucket."""
    b = bucket(finding)
    return dict(REWARDS[b], bucket=b) if b else None


def evidence_md(finding: Dict[str, Any]) -> List[str]:
    lab = label(finding)
    if not lab:
        return []
    return ["Reward: %s (read %s, %s)" % (lab["reward"], AS_OF, CATEGORIES_URL), "", "Evidence to attach:", ""] + [
        "- [ ] %s" % e for e in lab["evidence"]]
