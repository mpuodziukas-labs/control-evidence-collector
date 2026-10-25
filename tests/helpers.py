"""Shared test helpers. Paths resolve from this file, so a copy of the repo tests itself."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
CASES = os.path.join(ROOT, "cases")
NOW = "2026-03-10T00:00:00Z"
COLLECTOR = os.path.join(ROOT, "collector.py")
QUESTIONNAIRE = os.path.join(ROOT, "questionnaire.py")


def workdir():
    base = os.path.join(ROOT, ".mutants", "work")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def fresh_copy(case="all_sufficient"):
    dest = workdir()
    shutil.copytree(os.path.join(CASES, case), dest, dirs_exist_ok=True)
    return dest


def put_raw(directory, name, text, sidecar=True):
    data = text.encode("utf-8")
    with open(os.path.join(directory, name), "wb") as fh:
        fh.write(data)
    if sidecar:
        with open(os.path.join(directory, name + ".sha256"), "w") as fh:
            fh.write(hashlib.sha256(data).hexdigest() + "\n")


def put(directory, name, value, sidecar=True):
    put_raw(directory, name, json.dumps(value, sort_keys=True), sidecar)


def read(directory, name):
    with open(os.path.join(directory, name), encoding="utf-8") as fh:
        return json.load(fh)


def by_id(evidence):
    return {c["control_id"]: c for c in evidence}


def run_all(namespace):
    names = [n for n, f in namespace.items() if n.startswith("test_") and callable(f)]
    passed = 0
    for n in names:
        try:
            namespace[n]()
            passed += 1
        except Exception:
            print("FAIL " + n)
            traceback.print_exc()
    print("%d/%d tests passed" % (passed, len(names)))
    sys.exit(0 if passed == len(names) else 1)
