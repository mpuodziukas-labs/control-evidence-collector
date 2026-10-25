import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import (CASES, NOW, QUESTIONNAIRE, read, run_all, workdir)  # noqa: E402
import collector  # noqa: E402
import questionnaire  # noqa: E402

CITABLE = {"SUFFICIENT", "INSUFFICIENT"}


def answers_for(name):
    d = os.path.join(CASES, name)
    now = read(d, "expected.json")["now"]
    ev = collector.collect(d, now)
    return ev, questionnaire.answer_all(ev, questionnaire.load_questions())


def test_ten_fixed_questions():
    qs = questionnaire.load_questions()
    assert len(qs) == 10
    assert len({q["id"] for q in qs}) == 10
    assert all(q["controls"] for q in qs)


def test_all_sufficient_every_answer_grounded_and_cited():
    _, ans = answers_for("all_sufficient")
    assert len(ans) == 10
    for a in ans:
        assert a["grounded"] is True
        assert a["citations"]
        assert all("[%s]" % c in a["answer"] for c in a["citations"])
        assert set(a) == {"question", "answer", "citations", "grounded"}


def test_stale_evidence_leaves_every_question_unanswerable():
    _, ans = answers_for("stale_recording")
    for a in ans:
        assert a["answer"] == "UNANSWERABLE from the recorded evidence"
        assert a["citations"] == []
        assert a["grounded"] is False


def test_insufficient_evidence_is_cited_and_says_so():
    _, ans = answers_for("force_push_allowed")
    q5 = [a for a in ans if "rewritten" in a["question"]][0]
    assert q5["citations"] == ["C05"]
    assert "INSUFFICIENT" in q5["answer"]
    assert q5["grounded"] is True


def test_unverifiable_and_not_applicable_are_never_cited():
    for name in ["missing_file", "malformed_json", "tampered_file", "not_applicable_actions_off"]:
        ev, ans = answers_for(name)
        verdict = {c["control_id"]: c["verdict"] for c in ev}
        for a in ans:
            assert all(verdict[c] in CITABLE for c in a["citations"]), (name, a["citations"])


def test_missing_control_makes_only_its_question_unanswerable():
    _, ans = answers_for("missing_file")
    unanswerable = [a for a in ans if a["citations"] == []]
    assert len(unanswerable) == 1
    assert "ownership" in unanswerable[0]["question"]


def test_is_grounded_needs_a_citation_in_every_sentence():
    ok = {"C02"}
    assert questionnaire.is_grounded("Review is required [C02].", ok) is True
    assert questionnaire.is_grounded("Review is required.", ok) is False
    assert questionnaire.is_grounded("Review is required [C02]. We also scan secrets.", ok) is False
    assert questionnaire.is_grounded("Review is required [C03].", ok) is False
    assert questionnaire.is_grounded("", ok) is False
    assert questionnaire.is_grounded(questionnaire.UNANSWERABLE, ok) is False


def test_grounded_counts_match_expected_for_every_case():
    for name in sorted(os.listdir(CASES)):
        if not os.path.isdir(os.path.join(CASES, name)):
            continue
        _, ans = answers_for(name)
        want = read(os.path.join(CASES, name), "expected.json")["grounded"]
        assert sum(a["grounded"] for a in ans) == want, name


def test_cli_writes_answers_json():
    d = workdir()
    ev_path, out = os.path.join(d, "evidence.json"), os.path.join(d, "answers.json")
    with open(ev_path, "w", encoding="utf-8") as fh:
        json.dump(collector.collect(os.path.join(CASES, "all_sufficient"), NOW), fh)
    r = subprocess.run([sys.executable, QUESTIONNAIRE, ev_path, "--out", out],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    with open(out, encoding="utf-8") as fh:
        assert len(json.load(fh)) == 10


if __name__ == "__main__":
    run_all(globals())
