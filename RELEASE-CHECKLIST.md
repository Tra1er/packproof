# Release checklist

This checklist is for maintainers preparing a tagged release.

## Before tagging

- [ ] GitHub Actions passes on Ubuntu, Windows and macOS for every supported Python version.
- [ ] Run PackProof on a real Windows 10/11 machine and inspect a representative delivery folder.
- [ ] Confirm symlinks/reparse points are skipped on the tested platform.
- [ ] Review the package preview and every default exclusion rule.
- [ ] Build a ZIP and verify it with an independent ZIP utility.
- [ ] Extract the ZIP to a separate folder and compare important files.
- [ ] Confirm `.env`, private-key files and other sensitive-name examples are excluded by default.
- [ ] Confirm `.env.example` and normal project configuration files remain included.
- [ ] Check the README, changelog, license and security policy.
- [ ] Do not attach real client data, private paths or unredacted reports to the release.

## Publishing

1. Update the version in `packproof/__init__.py` and `pyproject.toml` together.
2. Update `CHANGELOG.md`.
3. Run the full test suite.
4. Commit the changes and wait for GitHub Actions to pass.
5. Create a version tag such as `v0.1.0` and publish release notes.
6. Attach a source archive only after the tagged source has passed the checks above.
