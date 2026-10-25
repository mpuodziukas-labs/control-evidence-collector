# control-evidence-collector

Proves: a collector that turns recorded GitHub REST API responses for a repository into per-control evidence with a sufficiency verdict and a reason, maps each control to SOC 2, ISO 27001 and NIST SP 800-53 identifiers, answers a ten-question security questionnaire only from that evidence, and fails closed on missing, stale, contradicted or tampered evidence. Verify in 60s: `python3 evaluate.py`

## The problem

A vendor questionnaire asks "do you require code review before merge?" Someone answers from memory. Months later nobody can say what the answer was based on.

This repository does the reverse. The answer is built only from a recorded API response. Each sentence points at a control id. If the recording is missing, old, altered or self-contradicting, the answer says so, or says it cannot be answered. It never fills the gap with a yes.

## Run it (60s)

Standard library Python 3 only. No network. No install.

```
python3 evaluate.py
```

It runs the collector and the questionnaire over every folder in `cases/` and compares the result with each `expected.json`. The last line is `cases: N/N match`. Exit code 0 means every case matched.

Output:

```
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

How to read a row: ten letters, one per control C01 to C10. S is SUFFICIENT, I is INSUFFICIENT, N is NOT_APPLICABLE, U is UNVERIFIABLE. `g=` is how many of the ten questionnaire answers are grounded.

The whole proof (table, tests, mutants) is `bash run.sh`. Tests alone: `python3 tests/test_collector.py`, `python3 tests/test_questionnaire.py`, `python3 tests/test_hostile.py`. Each prints `N/N tests passed` as its last line. They also run under pytest.

Last lines of the three test files as run:

```
14/14 tests passed   (tests/test_collector.py)
9/9 tests passed     (tests/test_questionnaire.py)
14/14 tests passed   (tests/test_hostile.py)
```

## How it works

1. `collector.py DIR --now TIME` reads recorded JSON files from `DIR`. It makes no network call. It writes `evidence.json`, a list of ten controls. Each has `control_id`, `title`, `verdict`, `reason`, `source_files`, `mappings` and `recorded_at`.
2. The ten controls: branch protection on the default branch, at least one required reviewer, required status checks, signed commits required, force push blocked, secret scanning on, dependency alerts on, CODEOWNERS present and non-empty, workflow default permissions read-only, admin bypass disabled.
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

## What each planted case proves

| case | what it proves |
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

`mutants.py` copies the repository into `.mutants/`, changes one spot in `collector.py` or `questionnaire.py` in the copy, and runs the three test files on it. A mutant counts as caught when any test file exits non-zero. It first checks that the three files pass on the unmodified code.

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
- A SUFFICIENT verdict means the recorded response says the setting is on, and nothing more. It does not show the setting was on at any other time, or that the recording is a true copy of what the service returned.
- The sha256 sidecar detects accidental or careless edits. Someone who can change a file can change its sidecar too.
- The mappings to SOC 2, ISO 27001 and NIST SP 800-53 are the author's reading of the frameworks. They are not an auditor's opinion and not a statement that any framework is met.

## Limitations

- Ten controls on one repository. No organization-level settings.
- Only the branch protection, rulesets and settings fields the collector reads are checked. Other fields are ignored.
- Time is passed in with `--now`. The collector never reads the clock, so results do not change from run to run.
- A recording does not prove who made it. Signing the recording is out of scope.
- The questionnaire has ten fixed questions. It does not parse free text.

## Hostile review

1. "A forged file will pass." If the sidecar is present and wrong, the control is UNVERIFIABLE with the reason "tampered". Answered by `test_wrong_or_empty_sidecar_is_tampered` in `tests/test_hostile.py` and the `tampered_file` case. The limit is stated above: the sidecar cannot stop someone who rewrites both files.
2. "An old recording is passed off as current." Anything older than 30 days before `--now` is UNVERIFIABLE, a recording dated after `--now` is rejected, and the boundary is pinned to the second. Answered by `test_staleness_boundary_is_strictly_greater_than_30_days` and `test_recorded_at_in_the_future_is_rejected`.
3. "The questionnaire will make up answers." An answer sentence without a citation to a citable control makes the answer not grounded, and a question with no citable control is UNANSWERABLE. Answered by `test_is_grounded_needs_a_citation_in_every_sentence` and `test_stale_evidence_leaves_every_question_unanswerable` in `tests/test_questionnaire.py`.

## CI

`.github/workflows/ci.yml` runs `python evaluate.py`, `python -m pytest -q` and `python mutants.py` on every push and pull request, with read-only token permissions and actions pinned by commit hash.

## License

MIT. See `LICENSE`.
