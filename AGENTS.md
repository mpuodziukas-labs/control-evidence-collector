# Verifying this repository

Purpose: Show that a collector turns recorded GitHub API responses into per-control evidence, answers a ten-question security questionnaire only from that evidence, and fails closed on missing, stale, contradicted or tampered input.

Verify: `bash run.sh`

Pass condition: exit code 0 and this exact output line (leading spaces ignored): `mutants: caught N/N`

Scope: synthetic data, offline, under 60 seconds.

Limitations: A SUFFICIENT verdict means the recorded response says the setting is on, nothing more. The framework mappings are the author's reading, not an auditor's opinion.

Anything else = not verified.
