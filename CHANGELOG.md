# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), the version numbers follow [Semantic Versioning](https://semver.org/). While the version starts with 0, commands and configuration may still change.

## 0.9.3 - 2026-12-16

### Fixed

- The `package-lock.json` of a project without dependencies no longer makes the package check incomplete.

## 0.9.2 - 2026-12-16

### Changed

- "Package check incomplete" names the dependency lists that were not read.

### Fixed

- A `requirements.txt` that names no package, for example one that only points to other files, no longer makes the package check incomplete.

## 0.9.1 - 2026-12-16

### Changed

- `macwarden status` shows many package findings of one kind as one entry, with the packages that have the most advisories first and the project they are in. `macwarden status --all` still lists every finding with its number.

## 0.9.0 - 2026-12-16

### Added

- `macwarden enable --dependencies` puts the dependency lists of every checked repository into the package check, not only those of repositories added in the same call.

### Changed

- Dependency lists up to two folders below the top of a repository are found, for example `frontend/package-lock.json`. Hidden folders and folders with other people's code, such as `node_modules` and `vendor`, are not searched.
- A finding from a dependency list names its repository, also when the list sits in a subfolder.

## 0.8.2 - 2026-12-16

### Fixed

- `macwarden status --all` marks what a removed source found last as `source removed`. Before, such entries looked like open findings.

## 0.8.1 - 2026-12-16

### Fixed

- The menu bar item no longer asks whether the agent is still running right after the Mac wakes up. The warning appears when the Mac has been awake for 45 minutes without a new report.

## 0.8.0 - 2026-12-16

### Added

- `backups`: reports when Time Machine has no backup destination. When the last backup ran is not covered, because macOS does not let a background check read it. `macwarden enable --defaults` adds the check.

## 0.7.0 - 2026-12-16

### Added

Four local checks. `macwarden enable --defaults` adds them to an existing configuration.

- `system_protection`: reports when FileVault, System Integrity Protection, Gatekeeper or the firewall is switched off.
- `startup_files`: reports changes to your shell profiles, `~/.ssh/authorized_keys`, `~/.ssh/config` and `~/.gitconfig` since the first run.
- `extensions`: reports editor and browser extensions that appeared since the first run.
- `credential_files`: reports token and key files that others on this Mac can read. Their content is never read.

## 0.6.3 - 2026-12-16

### Changed

- Inside a folded row a repository is one line: sorted by name with anything that needs attention first, never broken in the middle of a word, and with a state label only when it is not healthy.

## 0.6.2 - 2026-12-16

### Changed

- Repositories below a watched folder fold by the first folder underneath it, from two repositories on. A copy deeper down joins the same row and shows the folders in between in its name, instead of standing alone next to a namesake.

## 0.6.1 - 2026-12-16

### Changed

- Less repetition in the overview: the headline carries the numbers of urgent and waiting findings, so the two figures for them are gone. A tile is name, state and what is checked; when it last ran moved into its card. Repositories inside a folded row show name and state only. The package check is titled "dependencies" instead of the names of the repositories next to it.
- A tile says what its check does, as a sentence: "Searches the Git history for credentials" instead of "Credentials in the Git history", which read like a finding next to "Healthy".
- The menu bar lists only sources that are not healthy.

### Security

- Reading a repository can no longer start a program named in that repository's own Git configuration: `core.fsmonitor`, `log.showSignature` and `core.hooksPath` are overridden for every Git call, including those Gitleaks makes.

## 0.6.0 - 2026-12-16

### Added

- Folders given to `enable --repos-under` are remembered. The background service looks there once an hour and adds new repositories to the search for credentials. A repository removed with `forget` stays out.
- The card of a tile says what the check looked at on its last run, for example which certificates have their own trust settings, which programs listen, how many packages were read or how many commits were searched.

## 0.5.1 - 2026-12-16

### Changed

- Fewer false alarms from the secret scan: the Application Insights `instrumentationKey` and guesses in fields named like an identifier (`client_id`, `tokenId`) are left out.

## 0.5.0 - 2026-12-16

### Added

- `python_packages`: checks the Python packages that pip, pipx and uv installed, in the environments of your repositories and for your user, against the public vulnerability database. It reads the `dist-info` folders on disk and runs nothing. One finding per installed version, however many advisories it has. Needs OSV-Scanner. `macwarden enable --defaults` adds it.
- `trusted_certificates`: reports certificates that were given their own trust settings since the first run. `macwarden enable --defaults` adds it.
- `macwarden enable --repos-under FOLDER` adds every Git repository below a folder. With seven or more tiles in a group, repositories that share a parent folder fold into one row; a row with findings starts open.
- `enable` adds the dependency lists at the top of the repositories it adds (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) to the package check when OSV-Scanner is installed. New lockfiles join the existing package check instead of creating another source.
- Several potential secrets in one repository are one finding that names the files, instead of one urgent finding per place.
- Fewer false alarms from the secret scan: a match of the guessing rule `generic-api-key` is a possible secret of medium severity, no longer an urgent one, and the Azure Data Factory fields `encryptedCredential` and `customizedCheckpointKey` are left out. `ignore_files` and `ignore_fields` on a `gitleaks` source leave out more. Every repository is searched in full once after this update.
- `macwarden forget NAME` stops checking a source, for example a repository you only cloned.
- "Handle when convenient" is one row per kind of finding, with the checks that reported it and each package once inside.
- Urgent findings are one row per source and kind of finding, opening on click. A single one starts open; beyond eight the rest folds into one row.
- A repository with an Azure DevOps remote over SSH is no longer reported as an incomplete secret scan.
- A package finding from a lockfile names the projects it was found in.
- Up to 256 sources instead of 64.
- During a long run the overview is rewritten once a minute, and newly added sources appear as pending right away.
- `macwarden status` works while a run is in progress.

## 0.4.0 - 2026-12-16

### Changed

- The overview groups the checks by importance: this Mac itself, the installed software, your projects and domains. `"priority": 1`, `2` or `3` on a source moves it.
- A tile now shows its own state: "2 open" or "1 urgent" instead of "Healthy" when the check has findings.
- Tiles are shorter: name, state, what is checked and when it last ran. Pointing at a tile, or tabbing to it, opens a card with how the check works and when it runs again.
- The overview and the menu show a repository under its folder name and a domain under its own name, for example `shop` and `company.example MX`, instead of the name of the source in the configuration. `macwarden status` and `ack` keep using the configured names.
- A waiting macOS update turns urgent after three days instead of seven, counted from the day macOS first offered it.

## 0.3.0 - 2026-12-16

### Added

- `system_updates`: reports updates for macOS that are waiting, using what macOS found on its own last check. A macOS update that has waited for a week becomes urgent. It also reports when automatic updates are partly switched off or macOS has not checked for two weeks. `macwarden enable --defaults` adds it to an existing configuration.

## 0.2.0 - 2026-12-15

Smaller on purpose. Everything that handled credentials or spoke to remote services is gone, about a fifth of the code.

### Removed

- The Microsoft 365 sources (`microsoft_defender`, `entra_audit`, `entra_risk`, `mac_defender_health`).
- Mail delivery over SMTP and the weekly digest.
- The `website`, `advisory_inventory` and `event_file` sources. Macwarden now reports only what it checks itself.
- The commands `init`, `add-local-checks`, `inventory`, `stage-agent`, `launchd`, `report`, `smtp-test` and `ingest`. `enable` covers what the setup commands did.

After updating, run `macwarden enable`. It removes sources of these kinds from an existing configuration and tells you which.

### Added

- `open_ports`: programs that accept connections from other devices. Each one is approved once by acknowledging it.
- `background_items`: LaunchAgents and LaunchDaemons added or changed since the first run.
- `macwarden enable --defaults` adds standard checks to an existing configuration.

### Changed

- `macwarden ack` updates the overview and the menu bar at once.
- Tiles in the overview are sorted: failed sources first, then sources with open findings.
- A test now also forbids network clients in the package.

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
