# PackProof

![ PackProof — Inspect files. Package with confidence. ](docs/aurora-banner.svg)

[Digital Works](https://tra1er.github.io/digital-work-portfolio/) · [v0.1.0 preview release](https://github.com/Tra1er/packproof/releases/tag/v0.1.0) · [Windows source ZIP](https://github.com/Tra1er/packproof/releases/download/v0.1.0/packproof-0.1.0.zip) · [Python wheel](https://github.com/Tra1er/packproof/releases/download/v0.1.0/packproof-0.1.0-py3-none-any.whl) · [Report an issue](https://github.com/Tra1er/packproof/issues)

---

**Inspect a folder. Catch common delivery problems. Build a verified ZIP.**

PackProof is a free, local-first file delivery checker for freelancers, small teams and anyone who needs to hand files to another person. It inventories a folder, flags items worth reviewing, checks a delivery checklist, detects exact duplicates and creates a ZIP containing a file inventory and SHA-256 manifest.

- No account, cloud service or API key.
- No third-party runtime dependencies.
- Original files are never modified or deleted.
- File contents are read only when hashing same-size duplicate candidates or building a package.
- Designed for Windows first; the Python application is cross-platform.

> **Status: 0.1.0 public preview.** The current release gate runs the automated test suite on Ubuntu and Windows with Python 3.10–3.13. An earlier full matrix also passed on macOS; manual device checks remain a separate release-checklist item. Please report platform-specific problems before relying on PackProof for important client deliveries.

## What it does

### Inspect

- Recursively inventory regular files in a selected folder.
- Show file count, total logical size, extension and modification time.
- Flag likely private-data filenames, temporary/backup files, OS metadata, empty files and names that may indicate drafts or old copies.
- Detect exact duplicates by hashing files that have the same size. Files with unique sizes are not read during duplicate detection.
- Check a user-supplied list of expected relative file or folder paths.
- Skip symbolic links, Windows reparse points and special files rather than following them.

### Review

- Search, filter and sort the file inventory.
- Review exact duplicate groups and likely sensitive filenames.
- Export JSON, CSV or Markdown inspection reports.

### Package

- Create a ZIP without changing the source folder.
- Exclude likely sensitive files, OS metadata, temporary files and version-control metadata by default. Each rule can be switched off.
- Optionally exclude common development dependency/cache folders.
- Optionally retain one copy of each exact duplicate group.
- Add `DELIVERY-README.md` and `.packproof/manifest.json` to the archive.
- Record each included file's relative path, byte size and SHA-256 checksum.
- Run a ZIP CRC check and verify every manifest checksum before enabling the download.

## Quick start on Windows

1. Install Python 3.10 or newer from [python.org](https://www.python.org/downloads/). During installation, enable the option to add Python to PATH if offered.
2. Download `packproof-0.1.0.zip` from the [v0.1.0 release](https://github.com/Tra1er/packproof/releases/tag/v0.1.0) and extract it.
3. Double-click `Start-Windows.bat`.
4. PackProof opens in your browser. Keep the terminal window open while using it.
5. Paste the absolute path to the folder you want to inspect, then select **Inspect folder**.
6. Review the report and package exclusions before creating the ZIP.

No `pip install` step is required. PackProof uses the Python standard library.

### Optional package installation

Download the wheel from the [v0.1.0 release](https://github.com/Tra1er/packproof/releases/tag/v0.1.0), then install it:

```bash
python -m pip install packproof-0.1.0-py3-none-any.whl
packproof ui
```

You can also use `packproof scan /path/to/delivery` for a JSON report. The source ZIP workflow above remains the simplest option on Windows.

## macOS and Linux

Python 3.10 or newer is required.

```bash
python3 -m packproof ui
```

Or run `./start.sh` from the extracted project directory. Keep the terminal open while PackProof is running.

## Command-line inspection

```bash
python -m packproof scan /absolute/path/to/delivery
```

Check expected files by passing one or more relative paths:

```bash
python -m packproof scan /absolute/path/to/delivery \
  --required index.html \
  --required assets/logo.svg \
  --required README.md
```

The command prints a JSON report to standard output. It does not create or modify files in the scanned folder.

## Package exclusions

The default package rules are intentionally conservative about common private and temporary files:

| Rule | Default | Examples |
|---|---:|---|
| Potentially sensitive names | Excluded | `.env`, private-key extensions, credential filenames and `secrets` folders |
| Operating-system metadata | Excluded | `.DS_Store`, `Thumbs.db`, `desktop.ini` |
| Temporary and backup files | Excluded | `.tmp`, `.bak`, `.old`, editor swap files |
| Version-control metadata | Excluded | `.git`, `.svn`, `.hg` directories |
| Development dependency folders | Included | `node_modules`, `.venv`, common caches |
| Extra copies of exact duplicates | Included | Optional: keep one copy per identical-content group |

You can change these settings before building a package. Additional exclusion patterns can be entered one per line. Patterns match a relative path or any path component; review the resulting exclusions carefully.

The package includes an inventory and checksum manifest. It does not include the full absolute source path in the archive manifest.

## Privacy and safety

- The local HTTP server binds to `127.0.0.1` on a randomly assigned port. It is not intended to be exposed to a network or reverse proxy.
- A random session token is held in the browser URL fragment and required for API requests.
- PackProof has no telemetry, analytics, remote APIs or account system.
- File contents are not scanned for passwords, personal information or malware. Sensitive-file warnings are based on names and paths only.
- Duplicate detection reads candidate file contents to calculate SHA-256 hashes. Packaging reads included files to create the ZIP and its manifest.
- Scanning and packaging can take time on large folders. The scanner has a 200,000-file safety limit.
- A file that changes while it is being hashed or after the inspection may be reported as an error; run a fresh inspection after changing source files.
- ZIP creation can require temporary disk space roughly comparable to the resulting archive. The temporary package is removed after download or when the app closes.
- A checksum proves that a packaged file matches its manifest; it does not prove that the file is correct, safe or appropriate to send.

## Important limitations

- Filename checks are heuristics. They can miss secrets with ordinary names and flag harmless files. Always review the source files and package exclusions.
- PackProof does not understand the meaning or completeness of a project. Use the expected-file checklist for explicit requirements.
- Exact duplicate detection only hashes files with matching sizes; a hashing error can prevent a duplicate match.
- The report shows logical file sizes, not guaranteed disk space savings.
- Symbolic links, reparse points and special files are skipped. PackProof does not follow them into other locations.
- PackProof does not delete, move, rename or edit source files.
- This release does not provide malware scanning, document-content inspection, PDF validation or a guarantee that a delivery meets a client's requirements.

## Development and tests

```bash
python -m unittest discover -s tests -v
python -m packproof ui
```

The app is built with Python's standard library and plain HTML, CSS and JavaScript. No frontend build step is needed.

## Contributing

Bug reports and focused improvements are welcome. Include your operating system, Python version, steps to reproduce and a sanitized error message. Do not upload client files, private folder paths, credentials or unredacted inspection reports to public issues.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidance, [SECURITY.md](SECURITY.md) for vulnerability reporting and [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) before publishing a tagged release.

## License

MIT. See [LICENSE](LICENSE).

---

PackProof is an independent project by [Digital Works](https://tra1er.github.io/digital-work-portfolio/).
