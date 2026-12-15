# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability in Macwarden. Use **Security → Report a vulnerability** in this repository, which opens a private report that only the maintainers can read.

Include the version (`macwarden --version`), your macOS version and the steps to reproduce. You can expect a first answer within a week. Fixes are released for the latest version only.

## What Macwarden does and does not do

- It reads and reports. It does not block, quarantine or remove anything, and it is not a replacement for antivirus or endpoint protection.
- It runs as your user, without administrator rights, and listens on no network port. The overview is a static local file without scripts.
- It stores no secrets in its configuration. Credentials for optional sources come from the macOS keychain or an environment variable.
- It runs the scanners you configure (Homebrew, OSV-Scanner, Gitleaks) with a reduced environment and only on the paths you name. Their findings are as good as those tools and their databases.
- While the Mac sleeps or is switched off, nothing is checked.
