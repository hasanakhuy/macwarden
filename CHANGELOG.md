# Changelog

## 0.1.0

First public version.

- `macwarden enable` and `disable` set up and remove the background service and the menu bar item.
- Checks for installed apps and command line tools, Homebrew packages, lockfiles, Git history, DNS records, a website resource, Microsoft 365 sources and alerts entered by hand.
- Local overview as a static page, menu bar item through SwiftBar, macOS notifications and optional mail delivery.
- Standard library only, no listening port, no shell; a test enforces these rules.
