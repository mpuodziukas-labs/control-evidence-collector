#!/usr/bin/env python3
"""Mutation check. Each mutant changes one spot in collector.py or questionnaire.py inside a
throwaway copy of the repo under .mutants/. The three test files then run on the copy.
A mutant is caught when any test file exits non-zero. Copies are left in place."""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = ["test_collector.py", "test_questionnaire.py", "test_hostile.py"]
C, Q = "collector.py", "questionnaire.py"

MUTANTS = [
    ("skip_staleness_check", C, "    if now - t > timedelta(days=MAX_DAYS):", "    if False:"),
    ("staleness_boundary_off_by_one", C, "now - t > timedelta(days=MAX_DAYS)", "now - t >= timedelta(days=MAX_DAYS)"),
    ("staleness_window_31_days", C, "MAX_DAYS = 30", "MAX_DAYS = 31"),
    ("future_recorded_at_accepted", C, "    if t > now:", "    if False:"),
    ("accept_bad_sha256", C, "        if want != hashlib.sha256(raw).hexdigest():", "        if False:"),
    ("sidecar_ignored", C, "    if os.path.isfile(side):", "    if False:"),
    ("uppercase_sidecar_rejected", C, "words[0].lower()", "words[0]"),
    ("missing_file_is_sufficient", C, "            return U, problems[name]", "            return S, problems[name]"),
    ("ignore_sources_disagree", C, "    if enforce and actors:", "    if False:"),
    ("zero_reviewers_sufficient", C, 'n >= 1:\n        return S, "%d approving', 'n >= 0:\n        return S, "%d approving'),
    ("force_push_allowed_sufficient", C, '    if enabled:\n        return I, "force pushes are allowed"',
     '    if False:\n        return I, "force pushes are allowed"'),
    ("malformed_json_becomes_empty_dict", C, '    except ValueError:\n        return None, "unreadable JSON: " + name',
     "    except ValueError:\n        return {}, None"),
    ("empty_directory_returns_nothing", C, "    return controls\n\n\ndef main", "    return controls if data else []\n\n\ndef main"),
    ("duplicate_keys_accepted", C, "    if len(keys) != len(set(keys)):", "    if False:"),
    ("nan_accepted", C, ", parse_constant=_const", ""),
    ("string_boolean_accepted", C, 'isinstance(inner.get("enabled"), bool)', 'isinstance(inner.get("enabled"), (bool, str))'),
    ("ungrounded_answer_marked_grounded", Q, '"grounded": is_grounded(answer, citable)})', '"grounded": True})'),
    ("empty_answer_counts_as_grounded", Q, "    if not sentences:\n        return False", "    if not sentences:\n        return True"),
    ("unverifiable_is_citable", Q, 'CITABLE = {"SUFFICIENT", "INSUFFICIENT"}', 'CITABLE = {"SUFFICIENT", "INSUFFICIENT", "UNVERIFIABLE"}'),
]


def run_tests(root):
    codes = []
    for t in TESTS:
        r = subprocess.run([sys.executable, os.path.join(root, "tests", t)], cwd=root,
                           capture_output=True, text=True)
        codes.append(r.returncode)
    return codes


def make_copy(base):
    root = tempfile.mkdtemp(dir=base)
    shutil.copytree(HERE, root, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".mutants", "__pycache__", ".git"))
    return root


def main():
    base = os.path.join(HERE, ".mutants")
    os.makedirs(base, exist_ok=True)
    clean = run_tests(HERE)
    passing = sum(1 for c in clean if c == 0)
    print("control %d/%d test files pass unmodified" % (passing, len(TESTS)))
    if passing != len(TESTS):
        return 1
    caught = 0
    for name, fname, old, new in MUTANTS:
        with open(os.path.join(HERE, fname), encoding="utf-8") as fh:
            source = fh.read()
        if source.count(old) != 1:
            print("INVALID %s (spot found %d times)" % (name, source.count(old)))
            continue
        mutated = source.replace(old, new)
        try:
            compile(mutated, fname, "exec")
        except SyntaxError:
            print("INVALID %s (does not compile)" % name)
            continue
        root = make_copy(base)
        with open(os.path.join(root, fname), "w", encoding="utf-8") as fh:
            fh.write(mutated)
        if any(c != 0 for c in run_tests(root)):
            caught += 1
            print("RED %s" % name)
        else:
            print("SURVIVED %s" % name)
    print("mutants: caught %d/%d" % (caught, len(MUTANTS)))
    return 0 if caught == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
