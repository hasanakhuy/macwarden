# Macwarden reference

Everything beyond the first steps in the [README](../README.md).

## Configuration

`macwarden enable` writes `~/Library/Application Support/Macwarden/monitor.json` and never changes an existing one, except to add the repositories, lockfiles and domains you pass on the command line. You can edit the file by hand. The [minimal template](../monitor.minimal.json) is a small valid file, the [full template](../monitor.example.json) shows every kind of source.

Every source needs a unique `name` and a `kind`. `interval_minutes` sets how often it is checked. `priority` (1, 2 or 3) moves a source to another group of the overview; without it the kind decides. `failure_after_minutes` sets after how long repeated failures show up as an urgent finding.

| Kind | What it checks | Options and limits |
|---|---|---|
| `mac_inventory` | Installed apps and command line tools: tool paths that others can write to, and the signatures of apps you list. | `verify_apps` takes exact app names or bundle IDs for the signature check. Nothing found is executed. |
| `system_updates` | Updates that macOS itself has found and not installed yet, and the automatic update switches. | Read from the update settings of macOS; Macwarden contacts no update server. A macOS update turns urgent after `urgent_after_days` (default 3, counted from the day macOS first offered it; 0 means at once). Other updates, such as the command line tools, stay at medium. |
| `open_ports` | Programs of your user that listen on a network port reachable from other devices. Ports bound to localhost are ignored. | Every such program is a finding until you acknowledge it, so each one is approved once. Read with `lsof`; programs of other users are not visible without administrator rights. |
| `background_items` | LaunchAgents and LaunchDaemons that were added or changed since the first run. | The first run records what exists and reports nothing. `folders` replaces the three standard folders. |
| `trusted_certificates` | Certificates that were given their own trust settings since the first run, for your user or by an administrator. | The first run records what exists and reports nothing. Read with `security dump-trust-settings`; only the names are compared, so a replaced certificate with the same name is not noticed. |
| `system_protection` | Whether FileVault, System Integrity Protection, Gatekeeper and the firewall are switched on. | Asked with `fdesetup`, `csrutil`, `spctl` and `socketfilterfw`. A switch that cannot be read is named on the tile and is not a finding. |
| `startup_files` | Files that run or decide something when you open a terminal, connect or use Git: your shell profiles, `~/.ssh/authorized_keys`, `~/.ssh/config`, `~/.gitconfig`. New or changed since the first run. | `files` replaces the standard list. |
| `extensions` | Extensions of VS Code, Cursor, Windsurf and of Chrome, Edge, Brave, Arc and Chromium that appeared since the first run. | Compared by name; an update of a known extension is not reported. Safari and Firefox are not read. |
| `credential_files` | Files that usually hold tokens or keys (`.databrickscfg`, `.netrc`, `.npmrc`, cloud and registry credentials, your private SSH keys) that others can read. | Only the permissions are looked at, never the content. `files` replaces the standard list; private keys in `~/.ssh` are always included. |
| `backups` | Whether Time Machine has a backup destination. | Asked with `tmutil destinationinfo`. When the last backup ran is not covered: macOS does not let a background check read it without Full Disk Access. Acknowledge the finding if you back up in another way. |
| `homebrew` | Known vulnerabilities in installed formulae through `brew vulns`. Casks are not covered. | Homebrew cannot check formulae without a usable source address and then calls the run incomplete. With `"tolerate_skipped": true` such a run counts as complete and the gap appears as a low-severity note. |
| `osv` | Known vulnerabilities and known malicious versions in the `lockfiles` you list. | Needs OSV-Scanner 2.7.1 or newer. With `offline: true` and `refresh_db: true` it downloads the public database and compares locally; in online mode package names go to OSV. `db_cache` names the database folder. |
| `python_packages` | Known vulnerabilities and known malicious versions in installed Python packages: the environments under `roots`, read from the `dist-info` folders on disk. | Uses OSV-Scanner like `osv`, with the same options. `enable` fills `roots` with the usual places of pip, pipx and uv and with `.venv` or `venv` in your repositories, and adds new ones on every run. Nothing is imported or executed. Packages that Homebrew formulae bundle inside the Cellar are not read. |
| `gitleaks` | Credentials in the Git history of the repository under `path`. | Needs Gitleaks 8. `mode` is `git` (history, default) or `dir` (working files). Findings are stored without the secret itself. Between full scans only new commits are searched; A finding of the guessing rule `generic-api-key` is a possible secret of medium severity, every other rule is urgent. `ignore_files` lists paths inside the repository whose findings are left out, and `ignore_fields` lists field names, for data that only looks like keys. `encryptedCredential` and `customizedCheckpointKey`, which Azure Data Factory writes into a repository by design, and the Application Insights `instrumentationKey` are always left out. So are guesses in fields named like an identifier, such as `client_id` or `tokenId`. `full_scan_days` (default 7) sets the full scan, `"incremental": false` switches the shortcut off. |
| `dns` | `record_type` (A, AAAA, CNAME, MX or NS) of `hostname` against the list in `expected`. | `enable --domain` records today's MX and NS records as the baseline and prints them, so you can confirm they are yours. |

For scanners you can give an absolute path under `executable` and a time limit under `timeout_seconds`. A scanner is not started if its program file is writable by others or belongs to another user. Never point `executable` at a script from a project you are checking.

## Findings and acknowledging

- **High and critical** findings count as urgent. They turn the shield red and, with `"local_notify": true`, trigger one macOS notification each. `enable` switches that on for a new configuration.
- **Medium and low** findings appear in the overview without a notification.
- `macwarden ack 12 13` acknowledges findings you have reviewed. The overview updates at once. An acknowledged finding comes back if its severity rises, or if it disappears and returns.
- A complete scan closes findings that are gone. A failed or incomplete scan keeps earlier findings open.

`macwarden notify-test` shows a test notification. macOS attributes it to Script Editor, whose notifications must be allowed in System Settings. With `"local_notify_open": true` the overview also opens when a new urgent finding arrives. With `"notify_via": "swiftbar"` the notification goes through SwiftBar and a click on it opens the overview; SwiftBar 2.1.1 shows an extra "already running" dialog on every such call, so `"system"` is the default.

## Background service and menu bar

`enable` copies the program into `runtime` in the data directory and loads a LaunchAgent, `~/Library/LaunchAgents/local.macwarden.plist`, that runs `macwarden run` at login and every 15 minutes. The copy is checked for changes every time you run `enable`. Logs go to `launchd.log` and `launchd-error.log` in the data directory. If a repository sits in a folder macOS protects, such as Documents, macOS asks for access on the first run.

The menu bar item is a small launcher in SwiftBar's plugin folder. It only reads `status.json`, which every run writes next to the overview. To tell a sleeping Mac from a silent service it notes the time of its last redraw in `menubar-seen`. If SwiftBar has no plugin folder yet, Macwarden uses `~/Library/Macwarden-MenuBar` and registers it. Never choose a project folder as the plugin folder: SwiftBar treats every file in it as a plugin.

## Commands

| Command | Purpose |
|---|---|
| `enable`, `disable` | Switch on and off. `enable` takes `--repo`, `--repos-under`, `--lockfile` and `--domain`, each repeatable. A folder given to `--repos-under` is remembered under `watch_folders`: the background service looks there once an hour and adds new repositories to the search for credentials, except those removed with `forget`. `enable` also takes `--defaults` to add standard checks an older configuration lacks. `--dependencies` adds the dependency lists of every checked repository to the package check. |
| `check`, `check --full` | Check now. |
| `open`, `status`, `ack` | Look at findings and acknowledge them. |
| `forget NAME…` | Stop checking a source, by its name or the folder name the overview shows, or every repository directly inside a folder you name. A repository removed this way is not added again by `--repos-under`. |
| `doctor` | See whether tools and paths exist for every source. |
| `notify-test` | Show a test notification. |
| `demo --html FILE` | Write an overview with sample data, without touching anything. |
| `run`, `menubar` | Used by the background service and by SwiftBar. |
