# dreamco-security-engineering

Cybersecurity engineering, static analysis, SBOM, and supply-chain security for the DreamCo engineering network.

## Working vertical slice

This repository provides a defensive secret-pattern scanner that reports only rule IDs, file paths, line numbers, and redacted findings, plus a SHA-256 source-file inventory. The inventory is deliberately labeled as a source-file inventory, not a complete package SBOM or dependency graph.

## Development

```bash
python -m pip install --no-deps --no-build-isolation .
python -m unittest discover -s tests -v
python -m dreamco_security_engineering.cli scan .
python -m dreamco_security_engineering.cli inventory .
```

Findings fail the CI scan. Never paste secrets into issues, test output, or generated evidence.
