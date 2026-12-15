# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), the version numbers follow [Semantic Versioning](https://semver.org/). While the version starts with 0, commands and configuration may still change.

## 0.1.4 - 2026-12-15

- Full check from the menu now starts in the background and shows "checking" right away.
- Tidier menu: the verdict is a full-colour line that opens the overview, the sources moved into a submenu with a mark per state.

## 0.1.3 - 2026-12-15

- Test fix only: one test assumed a machine without findings and failed on the macOS test runner. No change to the program.

## 0.1.2 - 2026-12-15

- Quick check and Full check in the menu now show "checked" next to the shield when they finish.
- Scanners are not started if their program file is writable by others or belongs to another user.
- `enable --domain` prints the DNS records it takes as the baseline, so you can confirm them.
- The overview states its limits at the bottom of the page.
- The menu bar launcher is prepared outside SwiftBar's folder, so SwiftBar never sees a second file.
- The test workflow pins its actions to commits.

## 0.1.1 - 2026-12-15

- The menu bar and the overview now count open items the same way.
- The menu no longer repeats the number of items when nothing is urgent.

## 0.1.0 - 2026-12-15

First public version.

- `macwarden enable` and `disable` set up and remove the background service and the menu bar item.
- Checks for installed apps and command line tools, Homebrew packages, lockfiles, Git history, DNS records, a website resource, Microsoft 365 sources and alerts entered by hand.
- Local overview as a static page, menu bar item through SwiftBar, macOS notifications and optional mail delivery.
- Standard library only, no listening port, no shell; a test enforces these rules.
