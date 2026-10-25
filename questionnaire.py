#!/usr/bin/env python3
"""Answer the ten fixed questions only from collector evidence.

Every sentence of an answer cites a control id. A question with no citable control is
UNANSWERABLE. Only SUFFICIENT and INSUFFICIENT verdicts can be cited.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CITABLE = {"SUFFICIENT", "INSUFFICIENT"}
UNANSWERABLE = "UNANSWERABLE from the recorded evidence"
CITE = re.compile(r"\[(C\d\d)\]")


def load_questions(path=None):
    with open(path or os.path.join(HERE, "questions.json"), encoding="utf-8") as fh:
        return json.load(fh)


def is_grounded(answer, citable_ids):
    """True only if the answer has sentences and every one cites a citable control id."""
    sentences = [s for s in re.split(r"(?<=\.)\s+", answer.strip()) if s]
    if not sentences:
        return False
    return all(any(c in citable_ids for c in CITE.findall(s)) for s in sentences)


def answer_all(evidence, questions):
    by_id = {c["control_id"]: c for c in evidence}
    citable = {i for i, c in by_id.items() if c["verdict"] in CITABLE}
    out = []
    for q in questions:
        cites = [i for i in q["controls"] if i in citable]
        if cites:
            answer = " ".join("%s is recorded as %s: %s [%s]." % (
                by_id[i]["title"], by_id[i]["verdict"], by_id[i]["reason"], i) for i in cites)
        else:
            answer = UNANSWERABLE
        out.append({"question": q["question"], "answer": answer, "citations": cites,
                    "grounded": is_grounded(answer, citable)})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Answer the questionnaire from evidence.json.")
    ap.add_argument("evidence", help="evidence.json written by collector.py")
    ap.add_argument("--questions", default=None)
    ap.add_argument("--out", default="answers.json")
    args = ap.parse_args(argv)
    with open(args.evidence, encoding="utf-8") as fh:
        evidence = json.load(fh)
    answers = answer_all(evidence, load_questions(args.questions))
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(answers, fh, indent=2)
        fh.write("\n")
    print("wrote %s: %d/%d grounded" % (args.out, sum(a["grounded"] for a in answers), len(answers)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
