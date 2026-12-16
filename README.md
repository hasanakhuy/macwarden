<img src="docs/icon.png" width="96" alt="">

# Macwarden

[![Tests](https://github.com/hasanakhuy/macwarden/actions/workflows/tests.yml/badge.svg)](https://github.com/hasanakhuy/macwarden/actions/workflows/tests.yml)

A local security monitor for the Mac. It runs in the background and checks whether installed programs and packages have known vulnerabilities, whether credentials sit in your repositories and whether the DNS records of your domain have changed. It shows the state as an overview in the browser and as a shield in the menu bar. An urgent incident triggers a macOS notification that names the first thing to do.

Macwarden only reads. It changes nothing on your system, needs no administrator rights and no account, and all data stays in your user folder. It does not replace antivirus software: detection comes from the connected checks, Macwarden brings the results together and tells you what to do first.

![Overview with sample data](docs/overview.png)

## What it covers

| Area | What Macwarden checks | Needs |
|---|---|---|
| System updates | macOS updates that are waiting, and whether automatic updates are on | nothing extra |
| Installed software | Apps and command line tools on this Mac, write permissions on tool paths, signatures of apps you name | nothing extra |
| Open ports | Programs that accept connections from other devices; you approve each one once | nothing extra |
| Background items | Programs newly set up to start by themselves, or changed since the first run | nothing extra |
| System protection | Whether FileVault, System Integrity Protection, Gatekeeper and the firewall are switched on | nothing extra |
| Startup files | Changes to your shell profiles and to the keys allowed to log in, where unwanted software likes to settle | nothing extra |
| Trusted certificates | Certificates this Mac was newly told to trust, which is how encrypted traffic gets read | nothing extra |
| Extensions | New extensions in editors and Chromium-based browsers | nothing extra |
| Credential files | Token and key files that others on this Mac can read; their content is never read | nothing extra |
| Backups | Whether a Time Machine backup is set up | nothing extra |
| Homebrew packages | Known vulnerabilities in installed formulae | Homebrew |
| Python packages | Known vulnerabilities in what pip, pipx and uv installed, in your projects and for your user | OSV-Scanner |
| Project dependencies | Known vulnerabilities and known malicious versions in lockfiles you name | OSV-Scanner |
| Source code | Credentials in the Git history of repositories you name | Gitleaks |
| Domain | Changes to the MX and NS records of domains you name | nothing extra |

Not covered: real-time protection, blocking or removing malware, outgoing network traffic, browser extensions, cloud accounts, other devices. Watching or blocking what leaves your Mac needs a system extension with elevated rights, which is exactly what Macwarden avoids; an outbound firewall such as LuLu or Little Snitch does that job. Macwarden runs its checks every 15 minutes and reports; it is one layer next to system updates and antivirus software, not a replacement for them.

## Design principles

A security tool should not itself be something to worry about. Macwarden is built to offer as little attack surface as possible:

- **Local.** Everything runs on your Mac under your user account. There is no server, no account, no telemetry and no update check.
- **No dependencies.** The package uses only the Python standard library. Nothing else is downloaded when you install it, and a test fails the build if that ever changes.
- **Few tools.** Macwarden starts only programs that ship with macOS, each by its absolute path. The scanners (Homebrew, OSV-Scanner, Gitleaks) and the menu bar host (SwiftBar) are optional, installed by you and used only if you switch the matching check on.
- **No open port.** Nothing listens on the network. The overview is a static file without scripts, opened straight from disk.
- **Read-only, no privileges.** No administrator rights, no system extension, no changes to your system. Macwarden reports; it does not block or delete.
- **Small and readable.** About three thousand lines of Python, so the code can be read before it is trusted.
- **No credentials.** Macwarden holds no passwords, tokens or API keys and never asks for one.

## Switching it on

You need macOS with Python 3.11 or newer. Macwarden itself uses only the standard library. So far it has been used on a current macOS release on Apple silicon; older releases are untested. The tests also run on GitHub's macOS and Linux machines.

```sh
brew install pipx
pipx install git+https://github.com/hasanakhuy/macwarden
macwarden enable
```

Replace `hasanakhuy/macwarden` with the address of this repository. `enable` does the rest:

1. It creates the configuration in `~/Library/Application Support/Macwarden`. An existing configuration is left as it is.
2. It loads a background service for your user account that checks after every login and then every 15 minutes.
3. If [SwiftBar](https://github.com/swiftbar/SwiftBar) is installed, it sets up the shield in the menu bar.
4. It waits for the first report and opens the overview.

Without further options Macwarden checks pending system updates, the installed apps and command line tools, open ports, background items, startup files, trusted certificates, the protections of macOS, extensions, the permissions of credential files and, if the tools are present, the Homebrew packages and the installed Python packages. An existing configuration gets checks that were added in a later version with `macwarden enable --defaults`. Add your own repositories and domains right away:

```sh
brew install gitleaks osv-scanner
macwarden enable --repo ~/Projects/my-project --domain company.example
```

`--repos-under ~/Projects` adds every Git repository below a folder at once, and repositories you create or clone there later are added by themselves. With many repositories the overview folds them by their parent folder. A repository is searched for credentials, and its dependency lists, up to two folders below the top, go into the package check. `--dependencies` does the same for the repositories that are already checked.

For the shield in the menu bar:

```sh
brew install --cask swiftbar
macwarden enable
```

## Day to day

| Command | What it does |
|---|---|
| `macwarden open` | Opens the overview in the browser. The page reloads every five minutes. |
| `macwarden check` | Checks the fast sources right away and refreshes the overview. With `--full` the expensive checks run too. |
| `macwarden status` | Shows open findings and the state of every source in the terminal. |
| `macwarden ack 12 13` | Acknowledges findings you have reviewed. The numbers are in the overview. |
| `macwarden doctor` | Checks whether tools and paths exist for every source. |
| `macwarden disable` | Stops the background service and removes the shield. Configuration and history stay in place. |

The shield in the menu bar is green when all is quiet, yellow when sources have failed, red with a count for urgent incidents and grey when no report has arrived for 45 minutes. The menu lists open incidents and every source with its last check. **Quick check** and **Full check** correspond to `check` and `check --full`.

After updating Macwarden, run `macwarden enable` once. The background service works with its own copy of the program under `runtime` in the data directory, and that copy is renewed in the process.

## What happens on your Mac

- **Files.** Configuration, history, overview and logs live in `~/Library/Application Support/Macwarden`, readable only by your user account. The service is defined in `~/Library/LaunchAgents/local.macwarden.plist`. In System Settings → General → Login Items & Extensions it appears as `macwarden` with its shield icon.
- **Network.** Macwarden itself opens no network connection. Two of the tools it starts do: Homebrew and OSV-Scanner download public vulnerability databases, and `dig` asks your DNS resolver.
- **Limits.** While the Mac sleeps or is switched off, nothing is checked or reported. Notifications appear only on this Mac.

To remove it completely:

```sh
macwarden disable
pipx uninstall macwarden
rm -r "$HOME/Library/Application Support/Macwarden"
rm -r "$HOME/Library/Macwarden-MenuBar"
```

## Trying it without installing

The demo needs no network and no credentials and changes nothing. It also runs on Linux.

```sh
git clone https://github.com/hasanakhuy/macwarden
cd macwarden
python3 -m macwarden demo --html demo.html
python3 -m unittest discover -s tests
```

## More

The [reference](docs/reference.md) covers the configuration file, every kind of source, how findings and acknowledging work, and all commands.

## Contributing

Bug reports and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). Please report vulnerabilities in Macwarden itself privately, see [SECURITY.md](SECURITY.md). Changes are listed in the [changelog](CHANGELOG.md). Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).

## Licence and notices

MIT, see [LICENSE](LICENSE). The software comes without warranty. It is a monitoring aid, not a guarantee that a Mac is free of compromise.

Macwarden bundles no third-party code. It calls tools you install yourself, each under its own licence: Homebrew, OSV-Scanner, Gitleaks and SwiftBar. The icons were drawn for this project.

Mac and macOS are trademarks of Apple Inc., registered in the U.S. and other countries and regions. Macwarden is an independent project and is not affiliated with or endorsed by Apple.
