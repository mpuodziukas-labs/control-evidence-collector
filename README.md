# control-evidence-collector

Shows: a collector that turns recorded GitHub REST API responses for a repository into per-control evidence with a sufficiency verdict and a reason. It maps each control to SOC 2, ISO 27001 and NIST SP 800-53 identifiers. It answers a ten-question security questionnaire only from that evidence. It fails closed on missing, stale, contradicted or tampered evidence. Run it in 60s: `python3 evaluate.py`

<!-- if-then:begin sha=a3f66883 -->
Marks a control UNVERIFIABLE when its recording is edited, stale, missing or unreadable.

| if | then | expect |
|---|---|---|
| you want to see a planted break (checksum check switched off) let the tampered_file recording pass and exit 1 | run `bash scripts/planted-demo.sh` | exit 1, last lines below |

```text
| stale_recording | UUUUUUUUUU g=0 | UUUUUUUUUU g=0 | yes |
| tampered_file | UUUUUSSSSU g=5 | SSSSSSSSSS g=10 | NO |
| unsigned_commits | SSSISSSSSS g=10 | SSSISSSSSS g=10 | yes |
| workflow_write_default | SSSSSSSSIS g=10 | SSSSSSSSIS g=10 | yes |
cases: 16/17 match
```

| caught | limit |
|---|---|
| case tampered_file expected UUUUUSSSSU but got SSSSSSSSSS (match NO); cases 16/17 match | SUFFICIENT means the recording says a setting is on; a sha256 sidecar catches careless edits, not someone who rewrites the file and its sidecar. |

Exit 1 here is the gate holding this repo's own planted cases. It does not grade any other result.
<!-- if-then:end -->

Requirements: Python 3, pytest.

## The problem

A vendor questionnaire asks "do you require code review before merge?" Someone answers from memory or from a screenshot taken during the last audit. Months later nobody can say what the answer was based on. That is evidence rot: the artifact that supported the answer is gone, aged out or never existed in a form that can be re-checked. Manual screenshots cannot be recomputed, cannot be diffed, and carry no timestamp an auditor can trust. Control drift does the rest: branch protection is loosened for a release, nobody re-collects, and the questionnaire keeps saying yes.

This repository does the reverse. The answer is built only from a recorded API response. Each sentence points at a control id. If the recording is missing, old, altered or self-contradicting, the answer says so, or says it cannot be answered. It never fills the gap with a yes.

## Quickstart

```sh
make test
```

`make selftest` runs the planted-bug check: each planted bug must make the tests fail.

## What this shows, and what it does not

Shows, each by a named case in `cases/` that `evaluate.py` scores:

- A verdict comes from a recorded response, with a reason that names the file or setting (`all_sufficient`, `no_branch_protection`, `force_push_allowed`).
- Old, future-dated, missing, unreadable or altered recordings turn the affected controls UNVERIFIABLE instead of passing (`stale_recording`, `missing_file`, `malformed_json`, `tampered_file`). The 30-day boundary is exact (`exactly_30_days`).
- Two recordings that disagree resolve to INSUFFICIENT, never SUFFICIENT (`sources_disagree`).
- A questionnaire answer without a citation to a citable control is not grounded, and a question with no citable control is UNANSWERABLE.
- The checks can fail. `mutants.py` breaks the collector or questionnaire in one place at a time. The tests catch 19 of 19 breaks.

Does not prove (Limitations):

- That the setting was on at any time other than the recording. SUFFICIENT means the recorded response says the setting is on, nothing more.
- That the recording is a true copy of what the service returned, or who made it. The sha256 sidecar detects accidental or careless edits. Someone who can change a file can change its sidecar too. Signing the recording is out of scope.
- Anything about a real repository. Every recording in `cases/` is synthetic.
- Scope beyond ten controls on one repository. No organization-level settings. Only the branch protection, rulesets and settings fields the collector reads are checked; other fields are ignored.
- Free-text questionnaires. There are ten fixed questions and no parsing of free text.
- Compliance with SOC 2, ISO 27001 or NIST SP 800-53. See the Mapping section.

## The one command

Standard library Python 3 only. No network. No install.

```
python3 evaluate.py
```

It runs the collector and the questionnaire over every folder in `cases/` and compares the result with each `expected.json`. The last line is `cases: N/N match`. Exit code 0 means every case matched. Real output:

<!-- results:start -->
```text
| case | expected | got | match |
|---|---|---|---|
| admin_bypass_present | SSSSSSSSSI g=10 | SSSSSSSSSI g=10 | yes |
| alerts_off | SSSSSSISSS g=10 | SSSSSSISSS g=10 | yes |
| all_sufficient | SSSSSSSSSS g=10 | SSSSSSSSSS g=10 | yes |
| codeowners_empty | SSSSSSSISS g=10 | SSSSSSSISS g=10 | yes |
| exactly_30_days | SSSSSSSSSS g=10 | SSSSSSSSSS g=10 | yes |
| force_push_allowed | SSSSISSSSS g=10 | SSSSISSSSS g=10 | yes |
| malformed_json | UUUUUSSSSU g=5 | UUUUUSSSSU g=5 | yes |
| missing_file | SSSSSSSUSS g=9 | SSSSSSSUSS g=9 | yes |
| no_branch_protection | IIIIISSSSI g=10 | IIIIISSSSI g=10 | yes |
| not_applicable_actions_off | SSSSSSSSNS g=9 | SSSSSSSSNS g=9 | yes |
| one_reviewer_missing | SISSSSSSSS g=10 | SISSSSSSSS g=10 | yes |
| secret_scanning_off | SSSSSISSSS g=10 | SSSSSISSSS g=10 | yes |
| sources_disagree | SSSSSSSSSI g=10 | SSSSSSSSSI g=10 | yes |
| stale_recording | UUUUUUUUUU g=0 | UUUUUUUUUU g=0 | yes |
| tampered_file | UUUUUSSSSU g=5 | UUUUUSSSSU g=5 | yes |
| unsigned_commits | SSSISSSSSS g=10 | SSSISSSSSS g=10 | yes |
| workflow_write_default | SSSSSSSSIS g=10 | SSSSSSSSIS g=10 | yes |

cases: 17/17 match
```
<!-- results:end -->

How to read a row: ten letters, one per control C01 to C10. S is SUFFICIENT, I is INSUFFICIENT, N is NOT_APPLICABLE, U is UNVERIFIABLE. `g=` is how many of the ten questionnaire answers are grounded.

The whole proof (table, tests, mutants) is `bash run.sh`. Tests alone: `python3 tests/test_collector.py`, `python3 tests/test_questionnaire.py`, `python3 tests/test_hostile.py`. Each prints `N/N tests passed` as its last line. They also run under pytest (`37 passed`). Last lines as run:

```
14/14 tests passed   (tests/test_collector.py)
9/9 tests passed     (tests/test_questionnaire.py)
14/14 tests passed   (tests/test_hostile.py)
```

## Mapping

A mapping, not an attestation or audit opinion. Two things are labeled separately in each row. The check column is GROUNDED when a named case in `cases/` fails if the check stops working. The code reads the recorded setting and a planted case shows the verdict flips. The mapping columns are INFERRED in every row. The SOC 2, ISO/IEC 27001:2022 Annex A and NIST SP 800-53 rev5 ids are the author's reading of which control a repository setting supports. No case enforces a mapping, and one setting seldom satisfies a whole control. The ids are the ones `collector.py` writes into `evidence.json`.

| id | what the code checks | check label | SOC 2 | ISO/IEC 27001:2022 | NIST SP 800-53 rev5 | mapping label |
|---|---|---|---|---|---|---|
| C01 | branch protection on the default branch | GROUNDED (`no_branch_protection`) | CC8.1 | A.8.32 | CM-3, CM-5 | INFERRED |
| C02 | at least one required reviewer | GROUNDED (`one_reviewer_missing`) | CC8.1 | A.8.32 | CM-3, CM-5 | INFERRED |
| C03 | required status checks | GROUNDED (`no_branch_protection`) | CC8.1 | A.8.29 | CM-3, SA-11 | INFERRED |
| C04 | signed commits required | GROUNDED (`unsigned_commits`) | CC6.1, CC8.1 | A.8.24 | AU-10, SI-7 | INFERRED |
| C05 | force push blocked | GROUNDED (`force_push_allowed`) | CC8.1 | A.8.15, A.8.32 | AU-9, CM-5 | INFERRED |
| C06 | secret scanning on | GROUNDED (`secret_scanning_off`) | CC6.1 | A.5.17, A.8.12 | IA-5, SI-4 | INFERRED |
| C07 | dependency alerts on | GROUNDED (`alerts_off`) | CC7.1 | A.8.8 | RA-5, SI-2 | INFERRED |
| C08 | CODEOWNERS present and non-empty | GROUNDED (`codeowners_empty`) | CC8.1 | A.5.2, A.5.3 | AC-5, CM-5 | INFERRED |
| C09 | workflow default permissions read-only | GROUNDED (`workflow_write_default`) | CC6.3 | A.8.2, A.8.3 | AC-6, CM-5 | INFERRED |
| C10 | admin bypass disabled | GROUNDED (`admin_bypass_present`) | CC6.1, CC8.1 | A.5.15, A.8.2 | AC-6, CM-5 | INFERRED |

Two rows to read with care. C04 maps signed commits to AU-10 (non-repudiation) and SI-7 (software and information integrity). A signature shows who held a key, not that a human intended the change. C06 maps secret scanning to IA-5 (authenticator management) and A.8.12 (data leakage prevention). Scanning detects exposure, it does not manage authenticators.

Not mapped: NIST AI RMF, ISO/IEC 42001 and the EU AI Act. This repository collects repository settings, and none of those frameworks' requirements are checked by it.

## How an auditor reproduces this in 2 minutes

1. Run `python3 evaluate.py`. Confirm the last line is `cases: 17/17 match` and the exit code is 0.
2. Collect from a clean recording: `python3 collector.py cases/all_sufficient --now 2026-03-10T00:00:00Z --out evidence.json`. Open `evidence.json`: ten controls, each with a verdict, a reason, the files read, the mappings and `recorded_at`.
3. Collect from an altered recording: `python3 collector.py cases/tampered_file --now 2026-03-10T00:00:00Z --out evidence.json`. Real verdict line: `U U U U U S S S S U`, with reasons such as `tampered: branch_protection.json` on C01 to C05 and C10.
4. Answer the questionnaire from it: `python3 questionnaire.py evidence.json --out answers.json`. Real output for the altered recording: `5/10 grounded`. The five questions that depend on the altered file are UNANSWERABLE.
5. Edit one byte of a file in a copy of `cases/all_sufficient`. Leave its `.sha256` sidecar alone and rerun step 2 against the copy. Watch the controls that read that file go UNVERIFIABLE.
6. Optional: `python3 mutants.py` ends with `mutants: caught 19/19`.

## Design decisions

- Fail closed with four verdicts. UNVERIFIABLE (cannot tell) is kept apart from INSUFFICIENT (the recording says the setting is off). Collapsing them would let a missing file read as a failed control, or worse, a pass.
- Answers are built from citations, not written. Every sentence ends with a control id, and only SUFFICIENT or INSUFFICIENT controls are citable. This makes "grounded" a mechanical property that a test can break.
- Time is an argument. The collector never reads the clock, so a result does not change from run to run. The 30-day boundary is strictly greater than: exactly 30 days is fresh.
- Optional sidecar, always checked when present. Requiring a sidecar would make every recording without one fail; ignoring a present one would let tampering through.
- Disagreement resolves down. When branch protection says admins are enforced and rulesets list bypass actors, the verdict is INSUFFICIENT.
- Type strictness. A string "true" where a boolean is expected, duplicate keys and NaN are UNVERIFIABLE, because a lenient parser is where forged evidence gets in.
- Recorded input, not live calls. The collector reads files and makes no network call, so the proof runs offline and the evidence can be archived and re-checked later.
- Mutants as the test of the tests. A passing suite shows little until a deliberately broken collector fails it.

## How it works

1. `collector.py DIR --now TIME` reads recorded JSON files from `DIR`. It makes no network call. It writes `evidence.json`, a list of ten controls. Each has `control_id`, `title`, `verdict`, `reason`, `source_files`, `mappings` and `recorded_at`.
2. The ten controls: branch protection on the default branch, at least one required reviewer, required status checks, signed commits required, force push blocked. Also: secret scanning on, dependency alerts on, CODEOWNERS present and non-empty, workflow default permissions read-only, admin bypass disabled.
3. Fail-closed rules, in order:
   - `recorded_at.json` missing, unreadable or in the future: every control is UNVERIFIABLE.
   - `recorded_at` older than 30 days before `--now`: every control is UNVERIFIABLE with the reason "evidence older than 30 days". Exactly 30 days is still fresh.
   - A needed file is missing: that control is UNVERIFIABLE and the reason names the file.
   - A file has a `<name>.sha256` sidecar that does not match its bytes: UNVERIFIABLE, reason "tampered". The sidecar is optional. When present it is always checked. Hex case does not matter.
   - A file is not valid JSON, has duplicate keys, has NaN, or has the wrong shape: UNVERIFIABLE.
   - A flag that should be a boolean but is a string such as "true": UNVERIFIABLE.
   - Two files disagree (branch protection enforces admins, rulesets list bypass actors): INSUFFICIENT, reason starts "sources disagree".
4. `questionnaire.py evidence.json` reads the ten questions in `questions.json`. For each question it cites only controls with a SUFFICIENT or INSUFFICIENT verdict. Every sentence of an answer ends with a citation such as `[C02]`. A question with nothing citable gets `UNANSWERABLE from the recorded evidence` and no citations. `grounded` is true only when the answer has sentences and every one cites a citable control. An unanswerable answer is not grounded.
5. `evaluate.py` runs both over every case and checks the result against `expected.json`.
6. `make_cases.py` wrote the fixtures in `cases/` once. It refuses to overwrite.

## What each planted case shows

| case | what it shows |
|---|---|
| all_sufficient | A complete, fresh, consistent recording gives ten SUFFICIENT verdicts and ten grounded answers. |
| no_branch_protection | A recorded "not protected" response makes every branch-based control INSUFFICIENT, not UNVERIFIABLE. |
| one_reviewer_missing | A required review count of 0 is INSUFFICIENT. |
| unsigned_commits | Signed commits switched off is INSUFFICIENT. |
| force_push_allowed | Force push allowed is INSUFFICIENT, and the answer cites it and says INSUFFICIENT. |
| secret_scanning_off | Secret scanning disabled is INSUFFICIENT. |
| alerts_off | Dependency alerts disabled is INSUFFICIENT. |
| codeowners_empty | A CODEOWNERS file with only comments is INSUFFICIENT. |
| workflow_write_default | A writable default workflow token is INSUFFICIENT. |
| admin_bypass_present | Admins not enforced and bypass actors listed is INSUFFICIENT. |
| stale_recording | A recording older than 30 days turns all ten controls UNVERIFIABLE and all ten questions UNANSWERABLE. |
| exactly_30_days | A recording exactly 30 days old is still fresh. Pins the boundary. |
| tampered_file | A file whose bytes no longer match its sidecar makes the controls that read it UNVERIFIABLE. Others stay SUFFICIENT. |
| sources_disagree | Enforced admins in one file and bypass actors in another is INSUFFICIENT, not SUFFICIENT. |
| missing_file | A missing CODEOWNERS recording makes only that control UNVERIFIABLE, and only its question UNANSWERABLE. |
| malformed_json | Broken JSON is UNVERIFIABLE with the reason "unreadable JSON", never treated as an empty object. |
| not_applicable_actions_off | With GitHub Actions disabled the workflow control is NOT_APPLICABLE and cannot be cited. |

## Mutants

`mutants.py` copies the repository into `.mutants/`, changes one spot in `collector.py` or `questionnaire.py` in the copy, and runs the three test files on it. A mutant counts as caught when any test file exits non-zero. It first checks that the three files pass on the unmodified code. Real output:

```
control 3/3 test files pass unmodified
RED skip_staleness_check
RED staleness_boundary_off_by_one
RED staleness_window_31_days
RED future_recorded_at_accepted
RED accept_bad_sha256
RED sidecar_ignored
RED uppercase_sidecar_rejected
RED missing_file_is_sufficient
RED ignore_sources_disagree
RED zero_reviewers_sufficient
RED force_push_allowed_sufficient
RED malformed_json_becomes_empty_dict
RED empty_directory_returns_nothing
RED duplicate_keys_accepted
RED nan_accepted
RED string_boolean_accepted
RED ungrounded_answer_marked_grounded
RED empty_answer_counts_as_grounded
RED unverifiable_is_citable
mutants: caught 19/19
```

## Honesty

- Every recording in `cases/` is synthetic. The repository name is `example-org/example-service`, the logins are placeholders, and the timestamps are fixed strings.
- No live API call is made. The collector reads files. The response shapes imitate api.github.com endpoints, with list endpoints wrapped in an object.
- The mappings to SOC 2, ISO 27001 and NIST SP 800-53 are the author's reading of the frameworks. They are not an auditor's opinion and not a statement that any framework is met.

## Hostile review

1. "A forged file will pass." If the sidecar is present and wrong, the control is UNVERIFIABLE with the reason "tampered". Answered by `test_wrong_or_empty_sidecar_is_tampered` in `tests/test_hostile.py` and the `tampered_file` case. The limit is stated above: the sidecar cannot stop someone who rewrites both files.
2. "An old recording is passed off as current." Anything older than 30 days before `--now` is UNVERIFIABLE. A recording dated after `--now` is rejected. The boundary is pinned to the second. Answered by `test_staleness_boundary_is_strictly_greater_than_30_days` and `test_recorded_at_in_the_future_is_rejected`.
3. "The questionnaire will make up answers." An answer sentence without a citation to a citable control makes the answer not grounded. A question with no citable control is UNANSWERABLE. Answered by `test_is_grounded_needs_a_citation_in_every_sentence` and `test_stale_evidence_leaves_every_question_unanswerable` in `tests/test_questionnaire.py`.

## CI

`.github/workflows/ci.yml` runs `python evaluate.py`, `python -m pytest -q` and `python mutants.py` on every push and pull request, with read-only token permissions and actions pinned by commit hash.

## License

MIT. See `LICENSE`.
