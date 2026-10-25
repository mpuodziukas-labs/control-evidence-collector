import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import (CASES, COLLECTOR, NOW, by_id, fresh_copy, put, read,  # noqa: E402
                     run_all, workdir)
import collector  # noqa: E402

LETTER = {"SUFFICIENT": "S", "INSUFFICIENT": "I", "NOT_APPLICABLE": "N", "UNVERIFIABLE": "U"}


def case_dir(name):
    return os.path.join(CASES, name)


def run_case(name):
    expected = read(case_dir(name), "expected.json")
    return by_id(collector.collect(case_dir(name), expected["now"])), expected


def test_all_sufficient_ten_controls():
    ev = collector.collect(case_dir("all_sufficient"), NOW)
    assert len(ev) == 10
    assert [c["control_id"] for c in ev] == ["C%02d" % i for i in range(1, 11)]
    assert all(c["verdict"] == "SUFFICIENT" for c in ev), [c["reason"] for c in ev]


def test_record_fields_and_mappings():
    for c in collector.collect(case_dir("all_sufficient"), NOW):
        assert set(c) == {"control_id", "title", "verdict", "reason", "source_files",
                          "mappings", "recorded_at"}
        assert set(c["mappings"]) == {"soc2", "iso27001", "nist80053"}
        assert all(c["mappings"][k] for k in c["mappings"])
        assert c["source_files"] and c["reason"] and c["title"]
        assert c["recorded_at"] == "2026-03-01T00:00:00Z"


def test_every_case_matches_expected_verdicts():
    names = sorted(n for n in os.listdir(CASES) if os.path.isdir(case_dir(n)))
    assert len(names) >= 12
    for n in names:
        ev, expected = run_case(n)
        got = {i: c["verdict"] for i, c in ev.items()}
        assert got == expected["verdicts"], (n, got)


def test_missing_file_reason_names_the_file():
    ev, _ = run_case("missing_file")
    assert ev["C08"]["verdict"] == "UNVERIFIABLE"
    assert ev["C08"]["reason"] == "missing file: codeowners.json"


def test_stale_recording_downgrades_everything():
    ev, _ = run_case("stale_recording")
    assert all(c["verdict"] == "UNVERIFIABLE" for c in ev.values())
    assert all(c["reason"] == "evidence older than 30 days" for c in ev.values())


def test_staleness_boundary_is_strictly_greater_than_30_days():
    d = case_dir("all_sufficient")
    assert all(c["verdict"] == "SUFFICIENT" for c in collector.collect(d, "2026-03-31T00:00:00Z"))
    late = collector.collect(d, "2026-03-31T00:00:01Z")
    assert all(c["reason"] == "evidence older than 30 days" for c in late)


def test_tampered_file_is_unverifiable():
    ev, _ = run_case("tampered_file")
    assert ev["C02"]["verdict"] == "UNVERIFIABLE"
    assert ev["C02"]["reason"] == "tampered: branch_protection.json"
    assert ev["C06"]["verdict"] == "SUFFICIENT"


def test_sources_disagree():
    ev, _ = run_case("sources_disagree")
    assert ev["C10"]["verdict"] == "INSUFFICIENT"
    assert "sources disagree" in ev["C10"]["reason"]


def test_malformed_json_is_unreadable_not_empty():
    ev, _ = run_case("malformed_json")
    assert ev["C01"]["verdict"] == "UNVERIFIABLE"
    assert ev["C01"]["reason"] == "unreadable JSON: branch_protection.json"


def test_unprotected_branch_marks_branch_controls_insufficient():
    ev, _ = run_case("no_branch_protection")
    for cid in ["C01", "C02", "C03", "C04", "C05", "C10"]:
        assert ev[cid]["verdict"] == "INSUFFICIENT", cid


def test_not_applicable_when_actions_off_or_no_workflows():
    ev, _ = run_case("not_applicable_actions_off")
    assert ev["C09"]["verdict"] == "NOT_APPLICABLE"
    d = fresh_copy()
    put(d, "workflows.json", {"total_count": 0, "workflows": []})
    assert by_id(collector.collect(d, NOW))["C09"]["verdict"] == "NOT_APPLICABLE"


def test_zero_reviewers_is_insufficient_and_one_is_sufficient():
    ev, _ = run_case("one_reviewer_missing")
    assert ev["C02"]["verdict"] == "INSUFFICIENT"
    assert by_id(collector.collect(case_dir("all_sufficient"), NOW))["C02"]["verdict"] == "SUFFICIENT"


def test_force_push_allowed_is_insufficient():
    ev, _ = run_case("force_push_allowed")
    assert ev["C05"]["verdict"] == "INSUFFICIENT"


def test_cli_writes_evidence_json():
    out = os.path.join(workdir(), "evidence.json")
    r = subprocess.run([sys.executable, COLLECTOR, case_dir("all_sufficient"), "--now", NOW,
                        "--out", out], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    with open(out, encoding="utf-8") as fh:
        assert json.load(fh) == collector.collect(case_dir("all_sufficient"), NOW)


if __name__ == "__main__":
    run_all(globals())
