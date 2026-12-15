<img src="docs/icon.png" width="96" alt="">

# Macwarden

A local security monitor for the Mac. It runs in the background and checks whether installed programs and packages have known vulnerabilities, whether credentials sit in your repositories and whether the DNS records of your domain have changed. It shows the state as an overview in the browser and as a shield in the menu bar. An urgent incident triggers a macOS notification that names the first thing to do.

Macwarden only reads. It changes nothing on your system, needs no administrator rights and no account, and all data stays in your user folder. It does not replace antivirus software: detection comes from the connected checks, Macwarden brings the results together and tells you what to do first.

![Overview with sample data](docs/overview.png)

## Switching it on

You need macOS with Python 3.11 or newer. Macwarden itself uses only the standard library.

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

Without further options Macwarden checks the installed apps and command line tools and, if present, the Homebrew packages. Add your own repositories and domains right away:

```sh
brew install gitleaks osv-scanner
macwarden enable --repo ~/Projects/my-project --domain company.example
```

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
- **Network.** Macwarden itself sends no usage data. Network access comes only from the sources you switch on: Homebrew and OSV-Scanner download public vulnerability databases, `dig` asks your DNS resolver, the Microsoft sources talk to Microsoft Graph, the optional mail delivery talks to your SMTP service.
- **Credentials.** The configuration holds no secrets. App secrets and SMTP passwords come from the macOS keychain or an environment variable.
- **Limits.** While the Mac sleeps or is switched off, nothing is checked or reported. The notification appears only on this Mac. For alerts on the go there is the optional mail delivery.

To remove it completely:

```sh
macwarden disable
pipx uninstall macwarden
rm -r "$HOME/Library/Application Support/Macwarden"
```

## Trying it without installing

The demo needs no network and no credentials and changes nothing. It also runs on Linux.

```sh
git clone https://github.com/hasanakhuy/macwarden
cd macwarden
python3 -m macwarden demo --html demo.html
python3 -m unittest discover -s tests
```

## Connecting more sources

1. **Antivirus without an interface.** Many protection programs for the Mac report findings only in their own app. Leave their macOS notifications switched on and enter a confirmed finding by hand as `endpoint_detection`, see "External events" below. If your product has a management console with mail alerts, keep those running as well.
2. **Packages and secrets.** Install the scanners with `brew install osv-scanner gitleaks`. Then add repositories and lockfiles with `enable --repo` and `enable --lockfile`, as in the example below. [OSV formula](https://formulae.brew.sh/formula/osv-scanner) · [Gitleaks formula](https://formulae.brew.sh/formula/gitleaks)
3. **Your own Microsoft 365 tenant.** For selected role and app changes the `entra_audit` source is enough; Defender on the Mac is not required for it. In **Entra → App registrations** register a single-tenant app, add the application permission `Microsoft Graph → AuditLog.Read.All` under **API permissions** and grant admin consent. Put tenant ID and client ID from the overview into the source and supply the app secret through the reference described below. Do not store credentials in JSON. Risk alerts such as "high user risk" need Entra ID P2 and the separate `entra_risk` source. [Register an app](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app) · [Audit permission](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list) · [Entra licensing](https://learn.microsoft.com/en-us/entra/fundamentals/licensing)
4. **Website, domain and third-party services.** For your own domain, `macwarden enable --domain company.example` watches the MX and NS records and takes today's state as the baseline. For a website, a stable HTTPS resource with a fixed hash works well. For customer tenants, leak warning services and canary tokens, keep their own alerts active until a trusted forwarder or the manual import is set up. The version inventory for editor extensions, MCP servers and casks needs confirmed advisory input.

Repositories, lockfiles and domains can be added at any time. The command may run as often as you like; existing entries are left untouched.

```sh
macwarden enable \
  --repo "$HOME/Projects/my-project" \
  --lockfile "$HOME/Projects/my-project/package-lock.json" \
  --domain company.example
```

| Kind | Configuration and limits |
|---|---|
| `mac_defender_health` | Reads the local state through `mdatp health --output json`. With `binary` you can give an absolute path that you have verified. The sensor state hints at limited protection. The actual Defender incidents come from the separate Graph source. [Microsoft macOS health status](https://learn.microsoft.com/en-us/defender-endpoint/mac-health-status) |
| `microsoft_defender` | Reads available Defender incidents through `SecurityIncident.Read.All` with admin consent. Open high and medium incidents and certain malware or account cases already classified as real are taken over. Single alerts without an incident can be missing. Test API access and a documented EDR test in the actual tenant. [Incident API](https://learn.microsoft.com/en-us/graph/api/security-list-incidents) · [Mac EDR test](https://learn.microsoft.com/en-us/defender-endpoint/edr-detection) |
| `entra_audit` | Reads the directory audit log with `AuditLog.Read.All` and admin consent. By default it covers selected successful role changes and app permissions. `operations` replaces that list with exact Entra operation names. The default window is 72 hours through `lookback_hours`. Audit delays and longer outages can leave gaps. [Audit API](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list) · [Event names](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) |
| `entra_risk` | Optional with Entra ID P2. Reads high user risk and confirmed compromised users with `IdentityRiskyUser.Read.All` and admin consent. It does not evaluate arbitrary sign-ins or other tenants. [Risky users API](https://learn.microsoft.com/en-us/graph/api/riskyuser-list) · [Licensing](https://learn.microsoft.com/en-us/entra/fundamentals/licensing) |
| `osv` | OSV-Scanner v2.7.1 or newer for the recommended mode `offline: true` and `refresh_db: true`. That mode downloads public databases and compares the explicitly named `lockfiles` locally. `db_cache` optionally names their directory. Known malicious versions alert at once, known severe vulnerabilities go into the overview. In online mode package metadata can go to OSV. [Offline mode](https://google.github.io/osv-scanner/usage/offline-mode/) · [Changelog](https://github.com/google/osv-scanner/blob/main/CHANGELOG.md) |
| `gitleaks` | Gitleaks v8 and an explicitly named local repository under `path`. `mode` defaults to `git` for the history, alternatively `dir` for files in the working directory. Reports hits without secret values. The first check can show old findings. [Gitleaks](https://github.com/gitleaks/gitleaks) |
| `homebrew` | Needs a version with `brew vulns --json`. Checks supported installed formulae through OSV. Casks are excluded. Homebrew skips formulae without a usable source address, and the run then counts as incomplete. With `"tolerate_skipped": true` a run in which only such formulae are missing counts as complete, and the gap appears as a low-severity note. [Homebrew](https://docs.brew.sh/Homebrew-Vulnerability-Management) |
| `advisory_inventory` | Compares `inventory_path` and `advisories_path` exactly by identifier and version. Supports VS Code extensions, MCP servers and Homebrew casks. You or an existing process maintain the inventory and the confirmed malware reports. |
| `dns` and `website` | Compare expected DNS values, or an HTTPS resource against an explicitly stored hash or a stable marker. Derive the expected value from a known good release. Dynamic pages can cause false alarms. The checks do not detect invisible changes on a host that keeps answering. |
| `event_file` | Reads a local, trusted hand-over format for third-party systems. An external service or an existing forwarding process has to deliver these signals. Customer audits, leak warning services, canary tokens and SSH admin alerts are not queried automatically without this channel. |

Graph sources use `tenant_id` and `client_id`. The application secret comes from an environment variable named in `secret_env`, or from the macOS keychain through `secret_keychain_service`. Separate applications per permission keep the risk small. For a terminal test an environment variable is enough. For the background service use a password entry in the login keychain with a unique service name and test access in the intended login session. Macwarden currently supports Graph client secrets. For a production app Microsoft prefers a certificate or a federated identity. [App credentials](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials)

For scanners you can optionally give an absolute trusted binary path under `executable` and a time limit under `timeout_seconds`. Do not configure scripts or scanners from a project under review as executables. Gitleaks and OSV only examine the paths you configured explicitly.

### External events and tool inventory

Queue a verified event locally. The next run reads it automatically.

```sh
macwarden ingest external-alerts canary demo-canary-001
```

In live use, pick unique pseudonymous source IDs. Supported types are `endpoint_detection`, `customer_identity`, `credential_leak`, `canary`, `malicious_dependency`, `website_admin`, `extension_advisory` and `mcp_advisory`. The event file holds one JSON object per line with `id`, `type` and optionally `occurred_at` with a time zone. Every line ends with a newline. Queue only confirmed alerts from a trusted channel. Do not pass on mail content, user accounts, passwords or tokens. Archive old lines after processing. The import limits the file to 1,000 lines and 2 MiB.

Store the tool inventory as a JSON list and confirmed malicious versions as NDJSON with one object per line. Example with fictitious identifiers:

```json
[{"kind":"vscode","id":"example.extension","version":"1.0.1"}]
```

```json
{"id":"demo-advisory-001","kind":"vscode","tool_id":"example.extension","version":"1.0.1"}
```

### Checking a local run

```sh
macwarden run --force --no-notify
macwarden status --all
macwarden report status.html
macwarden ack 1
```

`ack` acknowledges a finding only in this monitor. Higher severities and newly appearing findings can still alert. A complete successful scan can close a finding that has disappeared. A failed or incomplete scan keeps earlier findings open. This status change says nothing about whether an incident has actually been cleaned up.

### Mail and notifications

Automatic delivery is possible with an optional `smtp` object. Sender and recipient must be real email addresses that your SMTP service accepts. The example uses reserved placeholders.

```json
{
  "smtp": {
    "host": "smtp.example.net",
    "port": 465,
    "mode": "tls",
    "from": "monitor@example.net",
    "to": "security-alerts@example.org",
    "user": "monitor@example.net",
    "password_keychain_service": "Macwarden-SMTP"
  }
}
```

Delivery needs an SMTP service that supports TLS and the configured SMTP credentials. Macwarden offers TLS or STARTTLS and currently has no SMTP OAuth connector. A separate mailbox that you also read on the go suits alerting best. `macwarden smtp-test` sends one test mail without incident data. Only its arrival in the mailbox confirms the delivery path. The mail text contains source, headline and first action. More sensitive details and portal links stay local. Failed deliveries are retried. If the SMTP server accepts the message but the local confirmation fails, a message can arrive twice.

Without SMTP, Macwarden can show new incidents of high severity or above as a macOS notification. `enable` switches this on for a new configuration; otherwise set `"local_notify": true` at the top level of `monitor.json`. Every incident is reported once. The notification names severity, headline, source, finding and the first action. `macwarden notify-test` shows a test notification. macOS attributes it to Script Editor, whose notifications must be allowed in System Settings. With `"local_notify_open": true` the local overview also opens in the browser when a new urgent incident arrives.

### Setting up the background service by hand

`macwarden enable` takes care of these steps. If you want to go through them one by one, for example for a trial period without notifications:

```sh
MON_HOME="$HOME/Library/Application Support/Macwarden"
MON_LABEL="local.macwarden"
macwarden init
macwarden stage-agent --no-notify
mkdir -p "$HOME/Library/LaunchAgents"
/usr/bin/install -m 600 "$MON_HOME/$MON_LABEL.plist" "$HOME/Library/LaunchAgents/$MON_LABEL.plist"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/$MON_LABEL.plist"
```

`stage-agent` copies the program into the data directory and creates the plist. Only `bootstrap` loads the service. It logs to `launchd.log` and `launchd-error.log`. If repositories to be checked sit in a folder protected by macOS, such as Documents, macOS asks for access on the first run. [Apple LaunchAgents](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)

The [minimal template](monitor.minimal.json) shows the smallest configuration, the [full template](monitor.example.json) has placeholders for every kind of source. Every source needs a unique `name`. `interval_minutes` limits how often it is queried. `failure_after_minutes` controls after how long repeated failures show up as an urgent finding.

### Menu bar

The item reads only `status.json` from the data directory, which Macwarden writes next to the overview on every run. SwiftBar calls it every 15 seconds. For that, `enable` places a small launcher in SwiftBar's plugin folder. If no folder is set there yet, Macwarden uses `~/Library/Macwarden-MenuBar` and registers it in SwiftBar. Never choose a project folder as the plugin folder: SwiftBar treats every file in it as a plugin.

With `"notify_via": "swiftbar"` at the top level of `monitor.json` Macwarden sends its notifications through SwiftBar, and a click on one then opens the overview. SwiftBar 2.1.1 also shows a "SwiftBar is already running" dialog on every such call. Until a version without that bug is installed, the default `"system"` is the better choice.

### Economical secret scanning

After every complete run the `gitleaks` source remembers the state of the repository and then only searches new commits. Earlier hits stay remembered. Every seven days a full scan over the whole history runs again, adjustable through `full_scan_days`. With `"incremental": false` the source checks everything every time.

### Alerting behaviour

- **High and critical** findings are delivered together on the next successful run. Medium severities are bundled every seven days by default. Low ones appear locally.
- Repeated IDs are suppressed. A correlation ID supplied explicitly by a source bundles related events. Mere closeness in time is not enough for that.
- Macwarden records its last successful run per source. While the Mac sleeps, is offline or switched off, this local process cannot send an alert. Native vendor alerts and external customer channels remain useful as independent delivery.
- The demo and the tests use simulated responses and local sample data. Live access to Microsoft, installed CLI tools and your own SMTP service needs acceptance testing in your environment.

## Contributing

```sh
python3 -m unittest discover -s tests
python3 tools/check_publish.py
```

The second command looks for user paths, email addresses, private network addresses, identifiers and keys in every file Git would add. Your own search terms such as name or company go line by line into `.private-patterns`, which Git ignores. With `--history` it also checks earlier revisions and the author details.

Please do not report vulnerabilities in Macwarden itself as a public issue. Use "Report a vulnerability" on the Security tab of this repository.

## Licence

MIT, see [LICENSE](LICENSE).
