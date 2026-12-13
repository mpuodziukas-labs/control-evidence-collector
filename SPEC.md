# Spec

Goal: turn recorded GitHub REST API responses for one repository into per-control evidence with a sufficiency verdict and a reason, map each control to SOC 2, ISO 27001 and NIST SP 800-53 ids, and answer a fixed questionnaire only from cited controls.

Inputs: the 17 synthetic case folders under `cases/` (recorded responses with sha256 sidecars, plus `expected.json`), `questions.json`. Offline, no network.

Outputs: one row per case (expected, got, match) ending `cases: N/N match`; the pytest summary; `mutants: K/K killed`.

Invariants: a verdict comes only from a recorded response; old, future-dated, missing, unreadable or altered recordings give UNVERIFIABLE, never a pass; two disagreeing recordings give INSUFFICIENT; an answer without a citation is not grounded; each planted fault in the collector or questionnaire turns the tests red.

Limits: SUFFICIENT means the recording says the setting is on, not that it was on at any other time; the data is synthetic; ten controls on one repository; no compliance claim. See the README Limitations section.

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | every case gives its expected control verdicts |
| test suite | `make test` | the evaluator and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each planted break is caught, exit 0 only when all are killed |
| results block | `make check` | the README output block equals what `report.py` prints from the code |
