# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability in Macwarden. Use **Security → Report a vulnerability** in this repository, which opens a private report that only the maintainers can read.

Include the version (`macwarden --version`), your macOS version and the steps to reproduce. You can expect a first answer within a week. Fixes are released for the latest version only.

## How this repository is checked

- Every push runs the tests on macOS and Linux, including the test that enforces the design rules.
- GitHub code scanning (CodeQL) analyses the Python code for security flaws.
- GitHub secret scanning with push protection blocks credentials from being committed.
- The actions used by the workflows are pinned to commits, and Dependabot proposes updates to those pins.
- Releases contain source code only. There are no binaries to scan or sign.

## What Macwarden does and does not do

- It reads and reports. It does not block, quarantine or remove anything, and it is not a replacement for antivirus or endpoint protection.
- It runs as your user, without administrator rights, and listens on no network port. The overview is a static local file without scripts.
- It holds no credentials. There is no password, token or API key anywhere in its configuration or code paths.
- It runs the scanners you configure (Homebrew, OSV-Scanner, Gitleaks) with a reduced environment and only on the paths you name. Their findings are as good as those tools and their databases.
- A repository it searches is treated as untrusted: Git runs without your global configuration, without fetching anything, and with the settings overridden that would let a repository's own configuration start a program (`core.fsmonitor`, `log.showSignature`, `core.hooksPath`).
- While the Mac sleeps or is switched off, nothing is checked.

## Attack surface

Macwarden uses only the Python standard library and has no install-time dependencies. `tests/test_monitor.py` enforces this, along with the rules that no subprocess goes through a shell and nothing listens on a socket.

Programs it starts, all part of macOS and called by absolute path with a reduced environment:

| Program | Purpose |
|---|---|
| `/bin/launchctl` | load and unload the background service |
| `/usr/bin/osascript` | show a notification, set the icon of the start script |
| `/usr/bin/open` | open the overview, start SwiftBar |
| `/usr/bin/defaults`, `/usr/bin/pgrep` | read SwiftBar's plugin folder, see whether it runs |
| `/usr/bin/codesign` | verify the signature of apps you name |
| `/usr/bin/dig` | DNS checks |
| `/usr/sbin/lsof` | list listening network ports |
| `/usr/bin/security` | list certificates with their own trust settings |
| `/usr/bin/fdesetup`, `/usr/bin/csrutil`, `/usr/sbin/spctl`, `/usr/libexec/ApplicationFirewall/socketfilterfw` | ask whether FileVault, System Integrity Protection, Gatekeeper and the firewall are switched on |
| `/usr/bin/tmutil` | ask whether Time Machine has a backup destination |

Optional programs you install yourself and that run only for the matching source: `brew`, `osv-scanner`, `gitleaks`, `git`. A scanner is not started if its program file is writable by others or belongs to another user.

Macwarden's own code opens no network connection. Outgoing connections come only from tools it starts for a configured source: Homebrew and OSV-Scanner fetch the public OSV database, `dig` asks your DNS resolver.
