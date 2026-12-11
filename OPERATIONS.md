# Operations

Defensive security policy checks and secret-safe logging.

Buddy discovers this repository through dreamco-repo.json and a reviewed adapter. CI is validation-only. No credentials are required for local tests. GPU or production integrations must remain disabled until explicitly configured, reviewed, and benchmarked.

Local tests: PYTHONPATH=src python -m unittest discover -s tests -v

Release only after CI passes, contracts are reviewed, and the central registry pins the approved commit SHA.


## Buddy capability manifest

`.dreamco/capability.json` declares basic regex-based redaction and HTTPS URL policy helpers only. It is not a complete secret scanner or security certification and must not be used as the sole security control for production.
