# Contributing

Thanks for considering a contribution to PackProof.

## Before opening an issue

- Search existing issues for the same problem.
- Include your operating system and Python version.
- Describe the smallest set of steps that reproduces the problem.
- Remove usernames, client names, private paths, file contents and credentials from logs or screenshots.

## Development setup

PackProof uses the Python standard library at runtime. Python 3.10 or newer is required.

```bash
python -m unittest discover -s tests -v
python -m packproof ui
```

The browser interface uses plain HTML, CSS and JavaScript. No frontend build step is required.

## Pull requests

- Keep changes focused and explain the user problem they solve.
- Add or update automated tests for behaviour changes.
- Do not add telemetry, remote APIs, bundled tracking or mandatory accounts.
- Do not make source-folder changes as part of inspection or packaging.
- Keep warnings conservative and explain false-positive/false-negative limitations.
- Run the full test suite before submitting.

## Security

Do not submit private delivery folders, credentials, personal data or unredacted inspection reports. See [SECURITY.md](SECURITY.md) for vulnerability reporting.
