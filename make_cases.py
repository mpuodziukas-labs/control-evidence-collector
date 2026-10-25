#!/usr/bin/env python3
"""Write the synthetic recordings under cases/. Run once; it refuses to overwrite.

The file shapes imitate recorded responses of these api.github.com endpoints:
  GET /repos/{owner}/{repo}                        -> repo.json
  GET /repos/{owner}/{repo}/branches/{b}/protection -> branch_protection.json
  GET /repos/{owner}/{repo}/vulnerability-alerts   -> vulnerability_alerts.json
  GET /repos/{owner}/{repo}/contents/.github/CODEOWNERS -> codeowners.json
  GET /repos/{owner}/{repo}/actions/permissions/workflow -> actions_permissions.json
Endpoints that return a bare list are wrapped in an object. Everything is invented.
"""
import copy
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "cases")
NOW = "2026-03-10T00:00:00Z"
IDS = ["C%02d" % i for i in range(1, 11)]
WORDS = {"S": "SUFFICIENT", "I": "INSUFFICIENT", "N": "NOT_APPLICABLE", "U": "UNVERIFIABLE"}

BASE = {
    "repo.json": {"full_name": "example-org/example-service", "default_branch": "main",
                  "archived": False, "private": False},
    "branch_protection.json": {
        "required_pull_request_reviews": {"required_approving_review_count": 1,
                                          "dismiss_stale_reviews": True},
        "required_status_checks": {"strict": True, "contexts": ["ci / test"], "checks": []},
        "required_signatures": {"enabled": True},
        "enforce_admins": {"enabled": True},
        "allow_force_pushes": {"enabled": False},
        "allow_deletions": {"enabled": False},
    },
    "vulnerability_alerts.json": {"status": "204"},
    "secret_scanning.json": {"status": "enabled"},
    "codeowners.json": {"status": "200", "path": ".github/CODEOWNERS",
                        "content": "# owners\n* @example-org/maintainers\n"},
    "workflows.json": {"total_count": 1, "workflows": [
        {"id": 1, "name": "ci", "path": ".github/workflows/ci.yml", "state": "active"}]},
    "actions_permissions.json": {"enabled": True, "allowed_actions": "selected",
                                 "default_workflow_permissions": "read",
                                 "can_approve_pull_request_reviews": False},
    "collaborators.json": {"collaborators": [
        {"login": "user-a", "permissions": {"admin": True, "push": True}},
        {"login": "user-b", "permissions": {"admin": False, "push": True}}]},
    "rulesets.json": {"rulesets": [
        {"id": 1, "name": "default-branch", "enforcement": "active", "bypass_actors": []}]},
    "recorded_at.json": {"recorded_at": "2026-03-01T00:00:00Z"},
}

BYPASS = [{"actor_type": "RepositoryRole", "bypass_mode": "always"}]


def dump(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def write_new(path, data):
    with open(path, "xb") as fh:
        fh.write(data)


def case(name, letters, grounded, edit=None, omit=(), raw=None, tamper=None, now=NOW):
    files = copy.deepcopy(BASE)
    if edit:
        edit(files)
    out = os.path.join(CASES, name)
    os.makedirs(out, exist_ok=False)
    for fname, obj in files.items():
        if fname in omit:
            continue
        body = (raw or {}).get(fname) or dump(obj)
        write_new(os.path.join(out, fname), (tamper or {}).get(fname) or body)
        digest = hashlib.sha256(body).hexdigest()
        write_new(os.path.join(out, fname + ".sha256"), (digest + "  " + fname + "\n").encode())
    expected = {"now": now, "verdicts": {i: WORDS[c] for i, c in zip(IDS, letters)},
                "grounded": grounded}
    write_new(os.path.join(out, "expected.json"), dump(expected))


def bp(f):
    return f["branch_protection.json"]


def main():
    os.makedirs(CASES, exist_ok=True)
    case("all_sufficient", "SSSSSSSSSS", 10)
    case("no_branch_protection", "IIIIISSSSI", 10,
         lambda f: f.update({"branch_protection.json": {"status": "404", "detail": "Branch not protected"}}))
    case("one_reviewer_missing", "SISSSSSSSS", 10,
         lambda f: bp(f)["required_pull_request_reviews"].update(required_approving_review_count=0))
    case("unsigned_commits", "SSSISSSSSS", 10,
         lambda f: bp(f).update(required_signatures={"enabled": False}))
    case("force_push_allowed", "SSSSISSSSS", 10,
         lambda f: bp(f).update(allow_force_pushes={"enabled": True}))
    case("secret_scanning_off", "SSSSSISSSS", 10,
         lambda f: f.update({"secret_scanning.json": {"status": "disabled"}}))
    case("alerts_off", "SSSSSSISSS", 10,
         lambda f: f.update({"vulnerability_alerts.json": {"status": "404"}}))
    case("codeowners_empty", "SSSSSSSISS", 10,
         lambda f: f["codeowners.json"].update(content="# no owners yet\n"))
    case("workflow_write_default", "SSSSSSSSIS", 10,
         lambda f: f["actions_permissions.json"].update(default_workflow_permissions="write"))

    def admin_bypass(f):
        bp(f).update(enforce_admins={"enabled": False})
        f["rulesets.json"]["rulesets"][0]["bypass_actors"] = BYPASS
    case("admin_bypass_present", "SSSSSSSSSI", 10, admin_bypass)
    case("stale_recording", "UUUUUUUUUU", 0,
         lambda f: f.update({"recorded_at.json": {"recorded_at": "2026-01-01T00:00:00Z"}}))
    case("exactly_30_days", "SSSSSSSSSS", 10,
         lambda f: f.update({"recorded_at.json": {"recorded_at": "2026-02-08T00:00:00Z"}}))
    changed = copy.deepcopy(BASE["branch_protection.json"])
    changed["required_pull_request_reviews"]["required_approving_review_count"] = 2
    case("tampered_file", "UUUUUSSSSU", 5, tamper={"branch_protection.json": dump(changed)})

    def disagree(f):
        f["rulesets.json"]["rulesets"][0]["bypass_actors"] = BYPASS
    case("sources_disagree", "SSSSSSSSSI", 10, disagree)
    case("missing_file", "SSSSSSSUSS", 9, omit=("codeowners.json",))
    case("malformed_json", "UUUUUSSSSU", 5,
         raw={"branch_protection.json": b'{"required_pull_request_reviews": {\n'})
    case("not_applicable_actions_off", "SSSSSSSSNS", 9,
         lambda f: f["actions_permissions.json"].update(enabled=False))


if __name__ == "__main__":
    main()
