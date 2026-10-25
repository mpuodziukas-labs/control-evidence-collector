import hashlib
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import (CASES, NOW, by_id, fresh_copy, put, put_raw, read,  # noqa: E402
                     run_all, workdir)
import collector  # noqa: E402


def collect(d, now=NOW):
    return by_id(collector.collect(d, now))


def test_nan_in_json_is_unreadable():
    d = fresh_copy()
    put_raw(d, "secret_scanning.json", '{"status": NaN}')
    ev = collect(d)
    assert ev["C06"]["verdict"] == "UNVERIFIABLE"
    assert ev["C06"]["reason"] == "unreadable JSON: secret_scanning.json"


def test_string_booleans_never_count_as_true():
    d = fresh_copy()
    bp = read(d, "branch_protection.json")
    bp["enforce_admins"] = {"enabled": "true"}
    bp["required_signatures"] = {"enabled": "true"}
    bp["allow_force_pushes"] = {"enabled": "false"}
    put(d, "branch_protection.json", bp)
    ev = collect(d)
    for cid in ["C04", "C05", "C10"]:
        assert ev[cid]["verdict"] == "UNVERIFIABLE", (cid, ev[cid]["reason"])


def test_duplicate_keys_are_rejected():
    d = fresh_copy()
    put_raw(d, "vulnerability_alerts.json", '{"status": "404", "status": "204"}')
    ev = collect(d)
    assert ev["C07"]["verdict"] == "UNVERIFIABLE"
    assert ev["C07"]["reason"] == "unreadable JSON: vulnerability_alerts.json"


def test_unknown_fields_change_nothing():
    d = fresh_copy()
    bp = read(d, "branch_protection.json")
    bp["surprise_field"] = {"enabled": False}
    put(d, "branch_protection.json", bp)
    base = collect(os.path.join(CASES, "all_sufficient"))
    assert {i: c["verdict"] for i, c in collect(d).items()} == {i: c["verdict"] for i, c in base.items()}


def test_empty_directory_is_ten_unverifiable_controls():
    ev = collector.collect(workdir(), NOW)
    assert len(ev) == 10
    assert all(c["verdict"] == "UNVERIFIABLE" for c in ev)


def test_directory_with_only_recorded_at():
    d = workdir()
    put(d, "recorded_at.json", {"recorded_at": "2026-03-01T00:00:00Z"})
    ev = collector.collect(d, NOW)
    assert len(ev) == 10
    assert all(c["verdict"] == "UNVERIFIABLE" for c in ev)
    assert all(c["reason"].startswith("missing file: ") for c in ev)


def test_recorded_at_in_the_future_is_rejected():
    ev = collector.collect(os.path.join(CASES, "all_sufficient"), "2026-02-01T00:00:00Z")
    assert all(c["verdict"] == "UNVERIFIABLE" for c in ev)
    assert all("future" in c["reason"] for c in ev)


def test_unreadable_recorded_at_value_is_rejected():
    d = fresh_copy()
    put(d, "recorded_at.json", {"recorded_at": "yesterday"})
    assert all(c["verdict"] == "UNVERIFIABLE" for c in collector.collect(d, NOW))
    put(d, "recorded_at.json", {"recorded_at": True})
    assert all(c["verdict"] == "UNVERIFIABLE" for c in collector.collect(d, NOW))


def test_sidecar_without_its_file_makes_that_file_missing():
    d = workdir()
    shutil.copytree(os.path.join(CASES, "all_sufficient"), d, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("rulesets.json"))
    assert os.path.isfile(os.path.join(d, "rulesets.json.sha256"))
    assert not os.path.exists(os.path.join(d, "rulesets.json"))
    ev = collect(d)
    assert ev["C10"]["verdict"] == "UNVERIFIABLE"
    assert ev["C10"]["reason"] == "missing file: rulesets.json"
    assert ev["C06"]["verdict"] == "SUFFICIENT"


def test_uppercase_hex_sidecar_is_accepted():
    d = fresh_copy()
    path = os.path.join(d, "secret_scanning.json.sha256")
    with open(os.path.join(d, "secret_scanning.json"), "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest().upper()
    with open(path, "w") as fh:
        fh.write(digest + "  secret_scanning.json\n")
    assert collect(d)["C06"]["verdict"] == "SUFFICIENT"


def test_wrong_or_empty_sidecar_is_tampered():
    d = fresh_copy()
    path = os.path.join(d, "secret_scanning.json.sha256")
    for text in ["0" * 64 + "\n", "", "not hex at all\n"]:
        with open(path, "w") as fh:
            fh.write(text)
        ev = collect(d)
        assert ev["C06"]["verdict"] == "UNVERIFIABLE", text
        assert ev["C06"]["reason"] == "tampered: secret_scanning.json"


def test_wrong_top_level_type_is_unverifiable():
    d = fresh_copy()
    put_raw(d, "branch_protection.json", "[1, 2, 3]")
    ev = collect(d)
    assert ev["C02"]["verdict"] == "UNVERIFIABLE"


def test_wrong_nested_types_are_unverifiable():
    d = fresh_copy()
    bp = read(d, "branch_protection.json")
    bp["required_pull_request_reviews"] = "yes"
    bp["required_status_checks"] = ["ci"]
    put(d, "branch_protection.json", bp)
    ev = collect(d)
    assert ev["C02"]["verdict"] == "UNVERIFIABLE"
    assert ev["C03"]["verdict"] == "UNVERIFIABLE"


def test_review_count_must_be_an_integer():
    for bad in [True, 1.5, "1", None]:
        d = fresh_copy()
        bp = read(d, "branch_protection.json")
        bp["required_pull_request_reviews"]["required_approving_review_count"] = bad
        put(d, "branch_protection.json", bp)
        assert collect(d)["C02"]["verdict"] == "UNVERIFIABLE", bad


if __name__ == "__main__":
    run_all(globals())
