#!/usr/bin/env python3
"""Turn recorded GitHub REST API responses into per-control evidence.

Reads a directory of JSON files and writes evidence.json. It never makes a network call.
Anything missing, stale, contradicted, tampered or malformed becomes UNVERIFIABLE or
INSUFFICIENT. It never becomes SUFFICIENT by default.
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta

TS = "%Y-%m-%dT%H:%M:%SZ"
MAX_DAYS = 30
S, I, N, U = "SUFFICIENT", "INSUFFICIENT", "NOT_APPLICABLE", "UNVERIFIABLE"

REPO, BP, VA, SS = "repo.json", "branch_protection.json", "vulnerability_alerts.json", "secret_scanning.json"
CO, WF, AP = "codeowners.json", "workflows.json", "actions_permissions.json"
CL, RS, RA = "collaborators.json", "rulesets.json", "recorded_at.json"
FILES = [REPO, BP, VA, SS, CO, WF, AP, CL, RS, RA]
NO_RULE = "default branch has no protection rule"


class Shape(Exception):
    """A response is readable but not shaped the way the control needs."""


def _pairs(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate keys")
    return dict(pairs)


def _const(name):
    raise ValueError("non-finite number " + name)


def load(directory, name):
    """Return (value, None) or (None, reason). Checks the optional sha256 sidecar."""
    path = os.path.join(directory, name)
    if not os.path.isfile(path):
        return None, "missing file: " + name
    with open(path, "rb") as fh:
        raw = fh.read()
    side = path + ".sha256"
    if os.path.isfile(side):
        with open(side, "r", encoding="utf-8", errors="replace") as fh:
            words = fh.read().split()
        want = words[0].lower() if words else ""
        if want != hashlib.sha256(raw).hexdigest():
            return None, "tampered: " + name
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_const)
    except ValueError:
        return None, "unreadable JSON: " + name
    if not isinstance(value, dict):
        return None, "unexpected JSON shape: " + name
    return value, None


def sub(obj, key, fname):
    value = obj.get(key)
    if value is not None and not isinstance(value, dict):
        raise Shape("%s is not an object in %s" % (key, fname))
    return value


def get_flag(obj, key, fname):
    inner = obj.get(key)
    if not isinstance(inner, dict) or not isinstance(inner.get("enabled"), bool):
        raise Shape("%s.enabled is missing or not a boolean in %s" % (key, fname))
    return inner["enabled"]


def get_list(obj, key, fname):
    items = obj.get(key, [])
    if not isinstance(items, list):
        raise Shape("%s is not a list in %s" % (key, fname))
    return items


def unprotected(bp):
    return not bp or bp.get("status") == "404"


def branch(d):
    name = d[REPO].get("default_branch")
    if not isinstance(name, str) or not name:
        raise Shape("default_branch is missing in " + REPO)
    return name


def c01(d):
    if unprotected(d[BP]):
        return I, NO_RULE
    return S, "protection rule recorded for default branch " + branch(d)


def c02(d):
    bp = d[BP]
    if unprotected(bp):
        return I, NO_RULE
    rv = sub(bp, "required_pull_request_reviews", BP)
    if rv is None:
        return I, "pull request reviews are not required"
    n = rv.get("required_approving_review_count")
    if isinstance(n, bool) or not isinstance(n, int):
        raise Shape("required_approving_review_count is not an integer in " + BP)
    if n >= 1:
        return S, "%d approving review(s) required before merge" % n
    return I, "no approving review is required before merge"


def c03(d):
    bp = d[BP]
    if unprotected(bp):
        return I, NO_RULE
    rs = sub(bp, "required_status_checks", BP)
    if rs is None:
        return I, "no required status checks"
    n = len(get_list(rs, "contexts", BP)) + len(get_list(rs, "checks", BP))
    if n >= 1:
        return S, "%d required status check(s)" % n
    return I, "required status check list is empty"


def c04(d):
    bp = d[BP]
    if unprotected(bp):
        return I, NO_RULE
    if "required_signatures" not in bp:
        return I, "signed commits are not required"
    if get_flag(bp, "required_signatures", BP):
        return S, "signed commits are required"
    return I, "signed commits are not required"


def c05(d):
    bp = d[BP]
    if unprotected(bp):
        return I, NO_RULE
    enabled = get_flag(bp, "allow_force_pushes", BP)
    if enabled:
        return I, "force pushes are allowed"
    return S, "force pushes are blocked"


def c06(d):
    status = d[SS].get("status")
    if status == "enabled":
        return S, "secret scanning is enabled"
    if status == "disabled":
        return I, "secret scanning is disabled"
    raise Shape("status is not enabled or disabled in " + SS)


def c07(d):
    status = d[VA].get("status")
    if status == "204":
        return S, "dependency alerts are enabled"
    if status == "404":
        return I, "dependency alerts are disabled"
    raise Shape("status is not 204 or 404 in " + VA)


def c08(d):
    co = d[CO]
    status, content = co.get("status"), co.get("content")
    if status == "404":
        return I, "no CODEOWNERS file"
    if status != "200" or not isinstance(content, str):
        raise Shape("CODEOWNERS response has no text content in " + CO)
    rules = [x for x in content.splitlines() if x.strip() and not x.strip().startswith("#")]
    if rules:
        return S, "CODEOWNERS has %d rule(s)" % len(rules)
    return I, "CODEOWNERS file is empty"


def c09(d):
    ap, wf = d[AP], d[WF]
    if not isinstance(ap.get("enabled"), bool):
        raise Shape("enabled is not a boolean in " + AP)
    if not ap["enabled"]:
        return N, "GitHub Actions are disabled"
    total = wf.get("total_count")
    if isinstance(total, bool) or not isinstance(total, int):
        raise Shape("total_count is not an integer in " + WF)
    if total == 0:
        return N, "no workflows recorded"
    perm = ap.get("default_workflow_permissions")
    if perm == "read":
        return S, "default workflow token is read-only"
    if perm == "write":
        return I, "default workflow token can write"
    raise Shape("default_workflow_permissions is not read or write in " + AP)


def c10(d):
    bp = d[BP]
    if unprotected(bp):
        return I, NO_RULE
    enforce = get_flag(bp, "enforce_admins", BP)
    actors = 0
    for ruleset in get_list(d[RS], "rulesets", RS):
        if not isinstance(ruleset, dict):
            raise Shape("a ruleset is not an object in " + RS)
        if ruleset.get("enforcement") == "active":
            actors += len(get_list(ruleset, "bypass_actors", RS))
    admins = 0
    for person in get_list(d[CL], "collaborators", CL):
        perms = person.get("permissions") if isinstance(person, dict) else None
        if isinstance(perms, dict) and perms.get("admin") is True:
            admins += 1
    if enforce and actors:
        return I, "sources disagree: %s enforces admins but %s lists %d bypass actor(s)" % (BP, RS, actors)
    if not enforce:
        return I, "admin bypass present: branch protection does not enforce admins"
    return S, "admins are enforced and rulesets list no bypass actors (%d admin collaborator(s) recorded)" % admins


# (id, title, files read, check, mappings). Mappings are the author's reading, not an auditor's.
CONTROLS = [
    ("C01", "Branch protection on default branch", [REPO, BP], c01,
     {"soc2": ["CC8.1"], "iso27001": ["A.8.32"], "nist80053": ["CM-3", "CM-5"]}),
    ("C02", "Required reviewers at least one", [BP], c02,
     {"soc2": ["CC8.1"], "iso27001": ["A.8.32"], "nist80053": ["CM-3", "CM-5"]}),
    ("C03", "Required status checks", [BP], c03,
     {"soc2": ["CC8.1"], "iso27001": ["A.8.29"], "nist80053": ["CM-3", "SA-11"]}),
    ("C04", "Signed commits required", [BP], c04,
     {"soc2": ["CC6.1", "CC8.1"], "iso27001": ["A.8.24"], "nist80053": ["AU-10", "SI-7"]}),
    ("C05", "Force push blocked", [BP], c05,
     {"soc2": ["CC8.1"], "iso27001": ["A.8.15", "A.8.32"], "nist80053": ["AU-9", "CM-5"]}),
    ("C06", "Secret scanning enabled", [SS], c06,
     {"soc2": ["CC6.1"], "iso27001": ["A.5.17", "A.8.12"], "nist80053": ["IA-5", "SI-4"]}),
    ("C07", "Dependency alerts enabled", [VA], c07,
     {"soc2": ["CC7.1"], "iso27001": ["A.8.8"], "nist80053": ["RA-5", "SI-2"]}),
    ("C08", "CODEOWNERS present and non-empty", [CO], c08,
     {"soc2": ["CC8.1"], "iso27001": ["A.5.2", "A.5.3"], "nist80053": ["AC-5", "CM-5"]}),
    ("C09", "Workflow default permissions read-only", [AP, WF], c09,
     {"soc2": ["CC6.3"], "iso27001": ["A.8.2", "A.8.3"], "nist80053": ["AC-6", "CM-5"]}),
    ("C10", "Admin bypass disabled", [BP, RS, CL], c10,
     {"soc2": ["CC6.1", "CC8.1"], "iso27001": ["A.5.15", "A.8.2"], "nist80053": ["AC-6", "CM-5"]}),
]


def freshness(data, problems, now):
    """Return (recorded_at text, reason). reason is None when the recording is usable."""
    if RA in problems:
        return None, problems[RA]
    text = data[RA].get("recorded_at")
    try:
        t = datetime.strptime(text, TS)
    except (TypeError, ValueError):
        return None, "recorded_at is not a valid timestamp"
    if t > now:
        return text, "recorded_at is in the future"
    if now - t > timedelta(days=MAX_DAYS):
        return text, "evidence older than %d days" % MAX_DAYS
    return text, None


def judge(files, check, data, problems):
    for name in files:
        if name in problems:
            return U, problems[name]
    try:
        return check(data)
    except Shape as exc:
        return U, str(exc)
    except (AttributeError, TypeError, KeyError):
        return U, "unexpected structure in " + ", ".join(files)


def collect(directory, now):
    """Return the list of control records for the recording in `directory`."""
    now_dt = datetime.strptime(now, TS)
    data, problems = {}, {}
    for name in FILES:
        value, problem = load(directory, name)
        if problem:
            problems[name] = problem
        else:
            data[name] = value
    recorded, stale = freshness(data, problems, now_dt)
    controls = []
    for cid, title, files, check, mappings in CONTROLS:
        if stale:
            verdict, reason = U, stale
        else:
            verdict, reason = judge(files, check, data, problems)
        controls.append({"control_id": cid, "title": title, "verdict": verdict, "reason": reason,
                         "source_files": list(files), "mappings": mappings, "recorded_at": recorded})
    return controls


def main(argv=None):
    ap = argparse.ArgumentParser(description="Collect control evidence from recorded API responses.")
    ap.add_argument("directory", help="folder of recorded JSON responses")
    ap.add_argument("--now", required=True, help="reference time, YYYY-MM-DDTHH:MM:SSZ")
    ap.add_argument("--out", default="evidence.json")
    args = ap.parse_args(argv)
    try:
        controls = collect(args.directory, args.now)
    except ValueError:
        print("--now is not a valid timestamp", file=sys.stderr)
        return 2
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(controls, fh, indent=2)
        fh.write("\n")
    print("wrote %s: %s" % (args.out, " ".join(c["verdict"][0] for c in controls)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
