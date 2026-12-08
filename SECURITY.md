# Security policy

## Supported version

Security reports are currently accepted for the latest version on the default branch and the latest tagged release.

## Reporting a vulnerability

Please do not publish exploitable vulnerabilities, private files, credentials or unredacted inspection reports in a public issue. Contact the maintainer privately through the contact method listed on the GitHub profile. Include the affected version, operating system, reproduction steps and impact where possible.

## Scope and design notes

PackProof is a local desktop utility with a loopback-only HTTP interface. It is not designed to be exposed to a LAN, public internet, reverse proxy or shared workstation. The local session token is required for API requests. Do not share the browser URL while PackProof is running.

PackProof does not inspect file contents for secrets or malware. Filename-based warnings are incomplete and must not be treated as a security scan. Review every package and its exclusions before sending it to someone else.
