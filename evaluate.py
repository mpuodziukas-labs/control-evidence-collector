#!/usr/bin/env python3
"""Run collector + questionnaire over every case and compare with expected.json."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "cases")
IDS = ["C%02d" % i for i in range(1, 11)]


def code(verdicts):
    return "".join(verdicts[i][0] for i in IDS) + " g=%d"


def run_case(name):
    """Return (expected_text, got_text). Any crash becomes a got_text that cannot match."""
    folder = os.path.join(CASES, name)
    try:
        with open(os.path.join(folder, "expected.json"), encoding="utf-8") as fh:
            expected = json.load(fh)
        want = code(expected["verdicts"]) % expected["grounded"]
    except (OSError, ValueError, KeyError) as exc:
        return "unreadable expected.json", "ERROR " + type(exc).__name__
    try:
        sys.path.insert(0, HERE)
        import collector
        import questionnaire
        evidence = collector.collect(folder, expected["now"])
        answers = questionnaire.answer_all(evidence, questionnaire.load_questions())
        verdicts = {c["control_id"]: c["verdict"] for c in evidence}
        got = code(verdicts) % sum(1 for a in answers if a["grounded"])
    except Exception as exc:  # a crash is a mismatch, never a pass
        return want, "ERROR " + type(exc).__name__
    return want, got


def main():
    names = sorted(n for n in os.listdir(CASES) if os.path.isdir(os.path.join(CASES, n)))
    rows, matched = [], 0
    print("| case | expected | got | match |")
    print("|---|---|---|---|")
    for n in names:
        want, got = run_case(n)
        ok = want == got
        matched += ok
        rows.append({"case": n, "expected": want, "got": got, "match": ok})
        print("| %s | %s | %s | %s |" % (n, want, got, "yes" if ok else "NO"))
    with open(os.path.join(HERE, "PROOF.json"), "w", encoding="utf-8") as fh:
        json.dump({"matched": matched, "total": len(names), "cases": rows}, fh, indent=2)
        fh.write("\n")
    print()
    print("cases: %d/%d match" % (matched, len(names)))
    return 0 if names and matched == len(names) else 1


if __name__ == "__main__":
    sys.exit(main())
